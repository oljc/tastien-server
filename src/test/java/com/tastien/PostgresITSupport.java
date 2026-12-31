package com.tastien;

import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.TestPropertySource;
import org.testcontainers.postgresql.PostgreSQLContainer;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ActiveProfiles("local")
@TestPropertySource(
        properties = {
            "springdoc.api-docs.enabled=false",
            "iam.test.ephemeral=true",
            "iam.local-admin.enabled=false",
            "iam.origin=http://127.0.0.1:{port}",
            "iam.keys=",
            "iam.sms.url="
        })
public abstract class PostgresITSupport {
    private static final class Database {
        static final PostgreSQLContainer POSTGRES = new PostgreSQLContainer("postgres:19.0");

        static {
            POSTGRES.start();
        }
    }

    @DynamicPropertySource
    static void database(DynamicPropertyRegistry properties) {
        String testUrl = System.getenv("TEST_DB_URL");
        if (testUrl == null) {
            var pg = Database.POSTGRES;
            properties.add("spring.datasource.url", pg::getJdbcUrl);
            properties.add("spring.datasource.username", pg::getUsername);
            properties.add("spring.datasource.password", pg::getPassword);
        } else {
            if (!testUrl.matches(
                    "jdbc:postgresql://(localhost|127\\.0\\.0\\.1)(:[0-9]+)?/tastien_it")) {
                throw new IllegalArgumentException(
                        "Use a dedicated local database named tastien_it");
            }
            properties.add("spring.datasource.url", () -> testUrl);
            properties.add("spring.datasource.username", () -> System.getenv("TEST_DB_USER"));
            properties.add("spring.datasource.password", () -> System.getenv("TEST_DB_PASSWORD"));
        }
    }
}
