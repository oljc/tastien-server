package com.tastien.session;

import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.RSADecrypter;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.tastien.web.*;
import java.nio.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.util.*;
import javax.crypto.*;
import javax.crypto.spec.*;
import org.springframework.core.env.Environment;
import org.springframework.stereotype.Component;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.json.JsonMapper;

@Component
final class CryptoService {
    static final SecureRandom RNG = new SecureRandom();
    private final JsonMapper json =
            JsonMapper.builder()
                    .enable(
                            DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES,
                            DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
                    .build();
    private final Map<String, RSAKey> rsa = new HashMap<>();
    private final byte[] dataKey, indexKey;
    final String kid;

    CryptoService(Environment env) throws Exception {
        kid = env.getProperty("iam.kid", "v1");
        String dir = env.getProperty("iam.keys", "");
        if (dir.isBlank()) {
            if (!env.getProperty("iam.test.ephemeral", Boolean.class, false)
                    || !env.matchesProfiles("local", "test"))
                throw new IllegalStateException("Configure IAM_KEYS");
            rsa.put(kid, new RSAKeyGenerator(3072).keyID(kid).generate());
            dataKey = random(32);
            indexKey = random(32);
        } else {
            Path path = Path.of(dir);
            for (String id : (kid + "," + env.getProperty("iam.previous", "")).split(",")) {
                var key = RSAKey.parse(Files.readString(path.resolve(id + ".jwk")));
                if (!key.isPrivate() || !id.equals(key.getKeyID()) || key.size() != 3072)
                    throw new IllegalStateException("Invalid IAM key");
                rsa.put(id, key);
            }
            dataKey = Files.readAllBytes(path.resolve("data.key"));
            indexKey = Files.readAllBytes(path.resolve("index.key"));
            if (dataKey.length != 32
                    || indexKey.length != 32
                    || MessageDigest.isEqual(dataKey, indexKey))
                throw new IllegalStateException("Invalid IAM storage keys");
        }
    }

    RSAKey encryptionPublicKey() {
        return rsa.get(kid).toPublicJWK();
    }

    static byte[] random(int n) {
        var b = new byte[n];
        RNG.nextBytes(b);
        return b;
    }

    static String encode(byte[] raw) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(raw);
    }

    static byte[] bytes(String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }

    static String secret() {
        return encode(random(32));
    }

    static byte[] decode(String value) {
        try {
            return Base64.getUrlDecoder().decode(Objects.requireNonNull(value));
        } catch (Exception e) {
            throw new ApiFailure(ApiError.UNREADABLE_REQUEST);
        }
    }

    byte[] digest(String domain, String text) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(indexKey, "HmacSHA256"));
            return mac.doFinal(bytes(domain + "\0" + text));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    byte[] seal(String domain, byte[] raw) {
        byte[] iv = random(12), cipher = crypt(Cipher.ENCRYPT_MODE, domain, iv, raw);
        return ByteBuffer.allocate(12 + cipher.length).put(iv).put(cipher).array();
    }

    byte[] open(String domain, byte[] sealed) {
        return crypt(
                Cipher.DECRYPT_MODE,
                domain,
                Arrays.copyOf(sealed, 12),
                Arrays.copyOfRange(sealed, 12, sealed.length));
    }

    private byte[] crypt(int mode, String domain, byte[] iv, byte[] raw) {
        try {
            var cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(mode, new SecretKeySpec(dataKey, "AES"), new GCMParameterSpec(128, iv));
            cipher.updateAAD(bytes(domain));
            return cipher.doFinal(raw);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("IAM data key failure");
        }
    }

    String decrypt(String payload, String action, RequestProof.Proof proof) {
        try {
            if (payload.length() > 16384) throw new IllegalArgumentException();
            var jwe = JWEObject.parse(payload);
            var h = jwe.getHeader();
            if (!h.getAlgorithm().equals(JWEAlgorithm.RSA_OAEP_256)
                    || !h.getEncryptionMethod().equals(EncryptionMethod.A256GCM)
                    || !Set.of("alg", "enc", "kid").equals(h.getIncludedParams()))
                throw new IllegalArgumentException();
            jwe.decrypt(new RSADecrypter(rsa.get(h.getKeyID()).toRSAPrivateKey()));
            var data = json.readTree(jwe.getPayload().toBytes()).asObject();
            if (!proof.fingerprint().equals(data.remove("keyThumbprint").asString())
                    || proof.timestamp() != data.remove("timestamp").asLong()
                    || !proof.nonce().equals(data.remove("nonce").asString()))
                throw new IllegalArgumentException();
            if (!action.equals(data.remove("action").asString()))
                throw new IllegalArgumentException();
            if (data.size() != 1 || !data.path("value").isString())
                throw new IllegalArgumentException();
            return data.path("value").asString();
        } catch (Exception e) {
            throw new ApiFailure(ApiError.UNREADABLE_REQUEST);
        }
    }
}
