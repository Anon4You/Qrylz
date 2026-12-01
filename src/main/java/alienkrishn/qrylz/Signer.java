package alienkrishn.qrylz;

import com.android.apksig.ApkSigner;
import com.android.apksig.ApkSigner.SignerConfig;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Collections;

/**
 * Signs an APK with the Android test key that is bundled in the jar.
 * <p>
 * The key is the one the platform itself is signed with, it is only meant for test
 * builds.
 */
final class Signer {

    private static final String CERTIFICATE = "/keys/testkey.x509.pem";
    private static final String PRIVATE_KEY = "/keys/testkey.pk8";

    private Signer() {
    }

    /**
     * Signs {@code input} and writes the result to {@code output}.
     * <p>
     * The signed apk is written next to the target and moved over it, so a failure
     * leaves the existing file untouched.
     *
     * @param input  apk to sign
     * @param output destination
     * @throws Exception when the key cannot be read or the apk cannot be signed
     */
    static void sign(File input, File output) throws Exception {
        File parent = output.getAbsoluteFile().getParentFile();
        if (parent != null) {
            Files.createDirectories(parent.toPath());
        }
        File temporary = File.createTempFile("qrylz-signed-", ".apk", parent);
        File repacked = File.createTempFile("qrylz-repacked-", ".apk", parent);
        boolean moved = false;
        try {
            // Drop the original apk prefix the patch layout leaves in the zip, like a
            // signer that repacks does; the payload rebuilds the origin from the asset.
            ApkOverlapper.compact(input, repacked);
            ApkSigner signer = new ApkSigner.Builder(Collections.singletonList(loadKey()))
                    .setV1SigningEnabled(true)
                    .setV2SigningEnabled(true)
                    .setV3SigningEnabled(true)
                    .setV4SigningEnabled(false)
                    .setCreatedBy("qrylz")
                    .setInputApk(repacked)
                    .setOutputApk(temporary)
                    .build();
            signer.sign();
            Files.move(temporary.toPath(), output.toPath(),
                    StandardCopyOption.REPLACE_EXISTING);
            moved = true;
        } finally {
            repacked.delete();
            if (!moved) {
                temporary.delete();
            }
        }
    }

    private static SignerConfig loadKey() throws Exception {
        X509Certificate certificate;
        try (InputStream in = resource(CERTIFICATE)) {
            certificate = (X509Certificate) CertificateFactory.getInstance("X.509")
                    .generateCertificate(in);
        }
        PrivateKey key;
        try (InputStream in = resource(PRIVATE_KEY)) {
            key = readPrivateKey(in.readAllBytes());
        }
        return new SignerConfig.Builder("qrylz", key,
                Collections.singletonList(certificate)).build();
    }

    private static PrivateKey readPrivateKey(byte[] bytes) throws Exception {
        PKCS8EncodedKeySpec spec = new PKCS8EncodedKeySpec(bytes);
        try {
            return KeyFactory.getInstance("RSA").generatePrivate(spec);
        } catch (InvalidKeySpecException e) {
            return KeyFactory.getInstance("DSA").generatePrivate(spec);
        }
    }

    private static InputStream resource(String name) throws IOException {
        InputStream in = Signer.class.getResourceAsStream(name);
        if (in == null) {
            throw new IOException("No bundled signing key: " + name);
        }
        return in;
    }
}
