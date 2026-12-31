package com.tastien.session.challenge;

import static org.assertj.core.api.Assertions.assertThat;

import com.tastien.PostgresITSupport;
import java.util.UUID;
import java.util.concurrent.Executors;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.simple.JdbcClient;

class ChallengeServiceIT extends PostgresITSupport {
    @Autowired ChallengeService challenges;
    @Autowired JdbcClient jdbc;

    @Test
    void onlyLatestImageCanBeUsed() {
        String session = UUID.randomUUID().toString();
        assertThat(challenges.replace(session)).startsWith("data:image/png;base64,");
        challenges.replace(session);
        assertThat(
                        jdbc.sql("select count(*) from challenge.login_captcha where session_id=?")
                                .param(session)
                                .query(Integer.class)
                                .single())
                .isOne();
        setAnswer(session);
        assertThat(challenges.consumeCurrent(session, " ABCD ")).isTrue();
        assertThat(challenges.consumeCurrent(session, "ABCD")).isFalse();
    }

    @Test
    void concurrentAttemptsConsumeOnce() throws Exception {
        String session = UUID.randomUUID().toString();
        challenges.replace(session);
        setAnswer(session);
        try (var executor = Executors.newVirtualThreadPerTaskExecutor()) {
            var first = executor.submit(() -> challenges.consumeCurrent(session, "ABCD"));
            var second = executor.submit(() -> challenges.consumeCurrent(session, "ABCD"));
            assertThat(java.util.List.of(first.get(), second.get()))
                    .containsExactlyInAnyOrder(true, false);
        }
    }

    private void setAnswer(String session) {
        jdbc.sql("update challenge.login_captcha set verifier=? where session_id=?")
                .param(Fingerprint.of(session, "ABCD"))
                .param(session)
                .update();
    }
}
