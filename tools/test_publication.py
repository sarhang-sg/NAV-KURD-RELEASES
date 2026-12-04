import unittest
from publish_android import APK, BASE, CERT, FILES, metadata, verify_signers


class PublicationTests(unittest.TestCase):
    def test_public_update_identity(self):
        receipt, update = metadata('a' * 40, 'b' * 64, 100_000_000)
        self.assertEqual(set(receipt['files']), {'apk'})
        self.assertEqual(receipt['files']['apk']['sha256'], update['apkSha256'])
        self.assertEqual(update['artifact']['url'], BASE + APK)
        self.assertEqual(update['artifact']['signingCertificateSha256'], CERT)
        self.assertEqual(update['versionCode'], 110007)
        self.assertEqual(FILES, {APK, 'latest.json', 'DOWNLOAD-RECEIPT.json', 'SHA256SUMS.txt'})

    def test_rejects_unpinned_or_malformed_inputs(self):
        for commit, checksum, size in [('main','b'*64,100_000_000), ('a'*40,'unknown',100_000_000),
                                       ('a'*40,'b'*64,0), ('a'*40,'b'*64,2**30)]:
            with self.subTest(commit=commit, size=size), self.assertRaises(ValueError):
                metadata(commit, checksum, size)

    def test_signature_output_requires_exact_single_signer(self):
        verify_signers('Verifies\nSigner #1 certificate SHA-256 digest: '+CERT.lower()+'\n')
        verify_signers('  Signer #1 certificate SHA-256 digest: '+':'.join(CERT[i:i+2] for i in range(0,len(CERT),2)))
        for signing in ('', 'Signer #1 certificate SHA-256 digest: '+'0'*64,
                        'Signer #1 certificate SHA-256 digest: '+CERT+'\nSigner #2 certificate SHA-256 digest: '+CERT):
            with self.assertRaises(ValueError):
                verify_signers(signing)
