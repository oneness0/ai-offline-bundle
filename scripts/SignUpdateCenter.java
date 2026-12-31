import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.cert.CertPath;
import java.security.cert.CertPathValidator;
import java.security.cert.CertificateFactory;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Base64;
import java.util.Collections;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;
import net.sf.json.JSONArray;
import net.sf.json.JSONObject;

/**
 * Signs a Jenkins update-center JSON payload using Jenkins's own
 * net.sf.json.JSONObject.writeCanonical implementation extracted from jenkins.war.
 *
 * Usage:
 *   java -cp <jenkins-war-libs> SignUpdateCenter.java \
 *     <unsigned.json> <leaf-key-pkcs8.pem> <leaf-cert.pem> <ca-cert.pem> <out-update-center.json>
 */
public class SignUpdateCenter {
    private static byte[] decodePemBlock(Path path, String type) throws Exception {
        String pem = Files.readString(path, StandardCharsets.UTF_8);
        String begin = "-----BEGIN " + type + "-----";
        String end = "-----END " + type + "-----";
        int startIdx = pem.indexOf(begin);
        int endIdx = pem.indexOf(end);
        if (startIdx < 0 || endIdx < 0 || endIdx <= startIdx) {
            throw new IllegalArgumentException("PEM block '" + type + "' not found in " + path);
        }
        String body = pem.substring(startIdx + begin.length(), endIdx).replaceAll("\\s+", "");
        return Base64.getDecoder().decode(body);
    }

    private static PrivateKey loadPrivateKey(Path path) throws Exception {
        byte[] der = decodePemBlock(path, "PRIVATE KEY");
        KeyFactory kf = KeyFactory.getInstance("RSA");
        return kf.generatePrivate(new PKCS8EncodedKeySpec(der));
    }

    private static X509Certificate loadCert(Path path) throws Exception {
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        try (var in = Files.newInputStream(path)) {
            return (X509Certificate) cf.generateCertificate(in);
        }
    }

    private static byte[] canonicalBytes(JSONObject json) throws Exception {
        JSONObject copy = JSONObject.fromObject(json);
        copy.remove("signature");
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (OutputStreamWriter writer = new OutputStreamWriter(baos, StandardCharsets.UTF_8)) {
            copy.writeCanonical(writer);
        }
        return baos.toByteArray();
    }

    private static void selfVerify(
            String jsonp, X509Certificate caCert) throws Exception {
        String prefix = "updateCenter.post(";
        String suffix = ");";
        String trimmed = jsonp.trim();
        if (!trimmed.startsWith(prefix) || !trimmed.endsWith(suffix)) {
            throw new IllegalStateException("Output is not valid JSONP updateCenter.post(...);");
        }
        String rawJson = trimmed.substring(prefix.length(), trimmed.length() - suffix.length());
        JSONObject parsed = JSONObject.fromObject(rawJson);
        JSONObject sigObj = parsed.getJSONObject("signature");
        if (sigObj == null || sigObj.isNullObject()) {
            throw new IllegalStateException("Missing signature block after re-parse");
        }

        // Validate cert chain against CA trust anchor
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        JSONArray certArr = sigObj.getJSONArray("certificates");
        if (certArr.size() < 2) {
            throw new IllegalStateException("Expected [leaf, ca] certificates in signature");
        }
        byte[] leafDer = Base64.getDecoder().decode(certArr.getString(0));
        X509Certificate leaf = (X509Certificate) cf.generateCertificate(new ByteArrayInputStream(leafDer));
        leaf.checkValidity();
        caCert.checkValidity();

        CertPath certPath = cf.generateCertPath(List.of(leaf));
        PKIXParameters params = new PKIXParameters(Set.of(new TrustAnchor(caCert, null)));
        params.setRevocationEnabled(false);
        CertPathValidator.getInstance("PKIX").validate(certPath, params);

        byte[] c14n = canonicalBytes(parsed);

        // Verify SHA-512 (hex)
        byte[] d512 = MessageDigest.getInstance("SHA-512").digest(c14n);
        String expD512 = sigObj.getString("correct_digest512");
        if (!HexFormat.of().formatHex(d512).equalsIgnoreCase(expD512)) {
            throw new IllegalStateException("Self-verify failed: SHA-512 digest mismatch");
        }
        Signature v512 = Signature.getInstance("SHA512withRSA");
        v512.initVerify(leaf.getPublicKey());
        v512.update(c14n);
        if (!v512.verify(HexFormat.of().parseHex(sigObj.getString("correct_signature512")))) {
            throw new IllegalStateException("Self-verify failed: SHA512withRSA signature invalid");
        }

        // Verify SHA-1 (Base64)
        byte[] d1 = MessageDigest.getInstance("SHA-1").digest(c14n);
        String expD1 = sigObj.getString("correct_digest");
        if (!Base64.getEncoder().encodeToString(d1).equals(expD1)) {
            throw new IllegalStateException("Self-verify failed: SHA-1 digest mismatch");
        }
        Signature v1 = Signature.getInstance("SHA1withRSA");
        v1.initVerify(leaf.getPublicKey());
        v1.update(c14n);
        if (!v1.verify(Base64.getDecoder().decode(sigObj.getString("correct_signature")))) {
            throw new IllegalStateException("Self-verify failed: SHA1withRSA signature invalid");
        }
        System.out.println("Self-verify OK: PKIX chain, SHA-512 (hex), and SHA-1 (Base64) all passed.");
    }

    public static void main(String[] args) throws Exception {
        if (args.length != 5) {
            System.err.println(
                    "Usage: SignUpdateCenter <unsigned.json> <leaf-key-pkcs8.pem> <leaf-cert.pem> <ca-cert.pem> <out.json>");
            System.exit(2);
        }
        Path unsignedPath = Path.of(args[0]);
        Path leafKeyPath = Path.of(args[1]);
        Path leafCertPath = Path.of(args[2]);
        Path caCertPath = Path.of(args[3]);
        Path outPath = Path.of(args[4]);

        PrivateKey leafKey = loadPrivateKey(leafKeyPath);
        X509Certificate leafCert = loadCert(leafCertPath);
        X509Certificate caCert = loadCert(caCertPath);

        String raw = Files.readString(unsignedPath, StandardCharsets.UTF_8);
        JSONObject json = JSONObject.fromObject(raw);
        json.remove("signature");

        byte[] c14n = canonicalBytes(json);

        // SHA-1 (Base64) — matches official Jenkins update-center.actual.json format
        byte[] sha1Digest = MessageDigest.getInstance("SHA-1").digest(c14n);
        Signature s1 = Signature.getInstance("SHA1withRSA");
        s1.initSign(leafKey);
        s1.update(c14n);
        byte[] sha1Sig = s1.sign();

        // SHA-512 (hex) — matches official Jenkins update-center.actual.json format
        byte[] sha512Digest = MessageDigest.getInstance("SHA-512").digest(c14n);
        Signature s512 = Signature.getInstance("SHA512withRSA");
        s512.initSign(leafKey);
        s512.update(c14n);
        byte[] sha512Sig = s512.sign();

        JSONArray certs = new JSONArray();
        certs.add(Base64.getEncoder().encodeToString(leafCert.getEncoded()));
        certs.add(Base64.getEncoder().encodeToString(caCert.getEncoded()));

        JSONObject sigObj = new JSONObject();
        sigObj.put("certificates", certs);
        sigObj.put("correct_digest", Base64.getEncoder().encodeToString(sha1Digest));
        sigObj.put("correct_signature", Base64.getEncoder().encodeToString(sha1Sig));
        sigObj.put("correct_digest512", HexFormat.of().formatHex(sha512Digest));
        sigObj.put("correct_signature512", HexFormat.of().formatHex(sha512Sig));
        json.put("signature", sigObj);

        String jsonp = "updateCenter.post(" + json.toString() + ");\n";
        selfVerify(jsonp, caCert);

        if (outPath.getParent() != null) {
            Files.createDirectories(outPath.getParent());
        }
        Files.writeString(outPath, jsonp, StandardCharsets.UTF_8);
        System.out.println("Wrote signed JSONP update center: " + outPath + " (" + jsonp.length() + " chars)");
    }
}
