package com.tastien.session;

import static org.assertj.core.api.Assertions.assertThat;

import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.tastien.PostgresITSupport;
import java.net.URI;
import java.net.http.*;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.ActiveProfiles;

@ActiveProfiles(inheritProfiles = false, profiles = "test")
class SecureCookieIT extends PostgresITSupport {
    @Test
    void bootstrapCreatesSecureHostOnlyCookie(@LocalServerPort int port) throws Exception {
        var key = new ECKeyGenerator(Curve.P_256).generate();
        var body =
                """
                {"crv":"P-256","x":"%s","y":"%s"}
                """
                        .formatted(key.getX(), key.getY());
        try (var client = HttpClient.newHttpClient()) {
            var request =
                    HttpRequest.newBuilder(
                                    URI.create(
                                            "http://127.0.0.1:" + port + "/api/v1/auth/bootstrap"))
                            .header("Content-Type", "application/json")
                            .POST(HttpRequest.BodyPublishers.ofString(body))
                            .build();
            var response = client.send(request, HttpResponse.BodyHandlers.discarding());
            assertThat(response.statusCode()).isEqualTo(200);
            assertThat(response.headers().allValues("set-cookie"))
                    .anySatisfy(cookie ->
                            assertThat(cookie)
                                    .startsWith("__Host-SESSION=")
                                    .contains("Secure", "HttpOnly", "Path=/", "SameSite=Lax")
                                    .doesNotContain("Domain="));
        }
    }
}
