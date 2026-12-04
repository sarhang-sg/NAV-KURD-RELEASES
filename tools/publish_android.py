"""Verify, publish, and anonymously read the intended NAV KURD Android update."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener, urlopen

REPO = 'sarhang-sg/NAV-KURD-RELEASES'
VERSION = '11.0.0'
BUILD = 110007
TAG = f'v{VERSION}-build.{BUILD}'
APK = f'NAV-KURD-{VERSION}.apk'
CERT = 'A24575438CD4E1AFD611FE2EC8F72EEF70D5C11F3FE9BAEF0E75D576ECCE1246'
BASE = f'https://github.com/{REPO}/releases/download/{TAG}/'
FILES = {APK, 'DOWNLOAD-RECEIPT.json', 'SHA256SUMS.txt', 'latest.json'}


def check(ok, message):
    if not ok:
        raise ValueError(message)


def digest(path):
    with path.open('rb') as file:
        return hashlib.file_digest(file, 'sha256').hexdigest()


def metadata(commit, sha, size):
    check(re.fullmatch('[0-9a-f]{40}', commit) and re.fullmatch('[0-9a-f]{64}', sha), 'Invalid immutable input')
    check(10*1024**2 <= size <= 256*1024**2, 'Invalid APK size')
    receipt = dict(versionName=VERSION, versionCode=BUILD, packageId='com.navkurd.app',
                   gitCommit=commit, signingCertificateSha256=CERT,
                   files={'apk':dict(name=APK, bytes=size, sha256=sha)})
    artifact = dict(version=VERSION, versionCode=BUILD, releaseTag=TAG, url=BASE+APK,
                    bytes=size, sha256=sha, gitCommit=commit, signingCertificateSha256=CERT)
    latest = dict(version=VERSION, versionCode=BUILD, packageName='com.navkurd.app',
                  directApkAvailable=True, directApkUrl=BASE+APK, apkSha256=sha, apkBytes=size,
                  artifact=artifact)
    return receipt, latest


def sdk_tools():
    # Match the independently verified Build 110006 transfer toolchain.
    sdk = Path(os.environ['ANDROID_HOME']) / 'build-tools' / '35.0.0'
    check((sdk/'apksigner').is_file() and (sdk/'aapt').is_file(),
          'Pinned Android 35.0.0 verification tools are unavailable')
    return sdk


def verify_signers(signing):
    signers = re.findall(r'Signer #\d+ certificate SHA-256 digest:\s*([a-fA-F0-9:]+)', signing)
    check([s.replace(':','').upper() for s in signers] == [CERT], 'APK signing certificate differs')


class NoRedirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def receive(folder, receipt):
    url = os.environ.pop('INPUT_APK_URL')
    parsed = urlsplit(url)
    check(parsed.scheme == 'https' and parsed.netloc == 'release-assets.githubusercontent.com'
          and parsed.path.startswith('/github-production-release-asset/'), 'Invalid release asset location')
    apk = folder/APK
    size = receipt['files']['apk']['bytes']
    try:
        with build_opener(NoRedirects).open(Request(url, headers={'User-Agent':'nav-kurd-distribution'}), timeout=180) as src, apk.open('wb') as out:
            check(src.status == 200 and int(src.headers['Content-Length']) == size, 'Remote size differs')
            shutil.copyfileobj(src, out, 1024*1024)
    except Exception:
        raise RuntimeError('Could not read the authorized APK. Renew the short-lived asset URL and rerun.') from None
    check(apk.stat().st_size == size and digest(apk) == receipt['files']['apk']['sha256'], 'APK bytes differ')
    sdk = sdk_tools()
    signing = subprocess.check_output([sdk/'apksigner','verify','--verbose','--print-certs',apk], text=True)
    verify_signers(signing)
    info = subprocess.check_output([sdk/'aapt','dump','badging',apk], text=True)
    package = re.search(r"^package: name='([^']+)' versionCode='(\d+)' versionName='([^']+)'", info, re.M)
    check(package and package.groups() == ('com.navkurd.app', str(BUILD), VERSION), 'APK manifest identity differs')
    print('Verified package identity, version code, certificate, byte count and SHA-256')


def gh(*args):
    return subprocess.check_output(['gh', *args])


def release():
    pages = json.loads(gh('api','--paginate','--slurp',f'repos/{REPO}/releases?per_page=100'))
    rows = [row for page in pages for row in page if row['tag_name'] == TAG]
    check(len(rows) <= 1, 'Tag identifies multiple releases')
    return rows[0] if rows else None


def await_release(predicate=lambda row: True, attempts=12):
    # GitHub's release list can lag behind successful draft creation or upload.
    for attempt in range(attempts):
        row = release()
        if row is not None and predicate(row):
            return row
        if attempt + 1 < attempts:
            time.sleep(5)
    raise ValueError('Release state did not become visible; resume the same immutable publication')


def publish(folder, receipt):
    check(os.environ['GITHUB_REPOSITORY'].lower() == REPO.lower() and os.environ['GITHUB_REF'] == 'refs/heads/main', 'Wrong publication target')
    tip = json.loads(gh('api', f'repos/{REPO}'))
    check(not tip['private'] and not tip['fork'] and tip['default_branch']=='main', 'Wrong distribution repository')
    expected = {name:(folder/name).stat().st_size for name in FILES}
    hashes = {name:digest(folder/name) for name in FILES}
    target = release()
    if target is None:
        gh('release','create',TAG,'-R',REPO,'--draft','--latest=false','--target',os.environ['GITHUB_SHA'],
           '--title',f'NAV KURD {VERSION} · Build {BUILD}','--notes',
           'Official signed update for com.navkurd.app. Includes navigation controls, shared two-wheeler routing and Sorani/English search.')
        target = await_release()
    check(target and not target['prerelease'], 'Expected stable or draft release')
    def existing(row):
        assets = row['assets']
        check(len({a['name'] for a in assets}) == len(assets), 'Duplicate public assets')
        for asset in assets:
            name = asset['name']
            check(name in FILES and asset['state'] == 'uploaded' and asset['size'] == expected[name]
                  and asset['digest'] == 'sha256:'+hashes[name], 'Existing asset differs; refusing replacement')
        return {asset['name'] for asset in assets}
    missing = FILES - existing(target)
    if missing:
        check(target['draft'], 'A published release is immutable')
        gh('release','upload',TAG,'-R',REPO,*(str(folder/n) for n in sorted(missing)))
    target = await_release(lambda row: existing(row) == FILES)
    check(existing(target) == FILES, 'Public asset set differs')
    if target['draft']:
        gh('api','--method','PATCH',f"repos/{REPO}/releases/{target['id']}",'-F','draft=false','-f','make_latest=true')
    print('Published or verified the exact immutable asset set')


def verify_public(receipt, latest):
    for name, value in [('DOWNLOAD-RECEIPT.json', receipt), ('latest.json', latest)]:
        with urlopen(Request(BASE+name,headers={'User-Agent':'nav-kurd-anonymous'}),timeout=60) as resp:
            check(json.load(resp) == value, 'Public metadata differs')
    with urlopen(BASE+APK, timeout=180) as resp:
        item = receipt['files']['apk']
        check(resp.status == 200 and int(resp.headers['Content-Length']) == item['bytes']
              and hashlib.file_digest(resp,'sha256').hexdigest() == item['sha256'], 'Anonymous public APK differs')
    print('Verified a complete anonymous APK download and update metadata')


def main():
    folder = Path(os.environ['RUNNER_TEMP'])/'nav-kurd-110007'
    folder.mkdir(exist_ok=True)
    receipt, latest = metadata(os.environ['SOURCE_COMMIT'],os.environ['APK_SHA256'],int(os.environ['APK_BYTES']))
    if sys.argv[1:] == ['receive']:
        receive(folder, receipt)
        for name, value in [('DOWNLOAD-RECEIPT.json',receipt),('latest.json',latest)]:
            (folder/name).write_text(json.dumps(value,indent=2)+'\n')
        (folder/'SHA256SUMS.txt').write_text(receipt['files']['apk']['sha256']+'  '+APK+'\n')
    elif sys.argv[1:] == ['publish']:
        publish(folder, receipt)
    elif sys.argv[1:] == ['verify']:
        verify_public(receipt, latest)
    else:
        raise SystemExit('Unknown operation')


if __name__ == '__main__':
    main()
