package com.tastien.web;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

class ApiErrorTest {
    @Test
    void failureCodesArePositiveAndUnambiguous() {
        assertThat(ApiError.values()).extracting(error -> error.code).doesNotHaveDuplicates();
        for (var error : ApiError.values()) {
            assertThat(error.code).isPositive();
            assertThat(error.status.isError()).isTrue();
            assertThat(error.message).isNotBlank();
        }
    }
}
