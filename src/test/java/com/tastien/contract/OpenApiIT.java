package com.tastien.contract;

import static org.assertj.core.api.Assertions.assertThat;

import com.tastien.PostgresITSupport;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.time.Duration;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.core.annotation.Order;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.test.context.TestPropertySource;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

@Import(OpenApiIT.Export.class)
@TestPropertySource(
        properties = {
            "DEMO_PASSWORD=",
            "springdoc.api-docs.enabled=true",
            "springdoc.packages-to-scan=com.tastien",
            "springdoc.default-produces-media-type=application/json",
            "springdoc.override-with-generic-response=false",
            "springdoc.writer-with-order-by-keys=true",
            "springdoc.api-docs.version=OPENAPI_3_1"
        })
class OpenApiIT extends PostgresITSupport {
    @TestConfiguration(proxyBeanMethods = false)
    static class Export {
        @Bean
        @Order(1)
        SecurityFilterChain export(HttpSecurity http) {
            return http.securityMatcher("/v3/api-docs")
                    .authorizeHttpRequests(auth -> auth.anyRequest().permitAll())
                    .build();
        }
    }

    @LocalServerPort int port;

    @Test
    void verifyVersionedSnapshot() throws Exception {
        String snapshot = export();
        Path candidate = Files.writeString(Path.of("target/openapi.json"), snapshot);
        Path released = Path.of("api/openapi.json");
        if (Boolean.getBoolean("contract.update")) {
            Files.createDirectories(released.getParent());
            Files.copy(candidate, released, StandardCopyOption.REPLACE_EXISTING);
        }
        assertThat(Files.mismatch(candidate, released))
                .as(
                        "Stale api/openapi.json. Compare target/openapi.json and regenerate with ./mvnw -Pintegration -Dcontract.update=true verify")
                .isEqualTo(-1L);
    }

    @Test
    void preserveSessionSemantics() throws Exception {
        var json = JsonMapper.builder().build();
        JsonNode api = json.readTree(export());
        assertThat(api.get("openapi").asString()).startsWith("3.1.");
        assertThat(api.has("servers")).isFalse();
        var paths = api.get("paths");
        assertThat(paths.at("/~1api~1v1~1auth~1login/post/security/0").propertyNames())
                .containsExactlyInAnyOrder("X-Signature", "X-Timestamp", "X-Nonce", "session");
        for (var removed : java.util.List.of("csrf", "config", "flow", "nonce", "login/sms"))
            assertThat(paths.has("/api/v1/auth/" + removed)).isFalse();
        var schemas = api.at("/components/schemas");
        assertThat(schemas.has("EncryptedRequest")).isFalse();
        assertThat(paths.has("/api/v1/auth/bootstrap")).isTrue();
        assertThat(paths.has("/api/v1/auth/keys")).isFalse();
        assertThat(schemas.at("/LoginRequest/properties/password/format").asString())
                .isEqualTo("jwe");
        var errorSchema = api.at("/components/responses/Error/content/application~1json/schema");
        assertThat(errorSchema.at("/properties/errors/minItems").asInt()).isOne();
        assertThat(errorSchema.at("/properties/errors/items/$ref").asString())
                .isEqualTo("#/components/schemas/FieldIssue");
        var unauthorized = json.readTree(get("/api/v1/me", 401));
        assertFields(unauthorized, errorSchema);
        assertThat(unauthorized.get("data").isNull()).isTrue();
    }

    private static void assertFields(JsonNode payload, JsonNode schema) {
        assertThat(payload.propertyNames())
                .containsExactlyInAnyOrderElementsOf(
                        schema.get("required").valueStream().map(JsonNode::asString).toList());
    }

    private String export() throws Exception {
        return ContractExport.normalize(get("/v3/api-docs", 200));
    }

    private String get(String path, int status) throws Exception {
        try (var client = HttpClient.newHttpClient()) {
            var request =
                    HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path))
                            .timeout(Duration.ofSeconds(10))
                            .build();
            var response = client.send(request, HttpResponse.BodyHandlers.ofString());
            assertThat(response.statusCode()).as(path).isEqualTo(status);
            return response.body();
        }
    }
}
