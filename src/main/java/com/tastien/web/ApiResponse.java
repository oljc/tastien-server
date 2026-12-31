package com.tastien.web;

import com.fasterxml.jackson.annotation.JsonInclude;
import java.util.List;
import org.jspecify.annotations.Nullable;
import org.slf4j.MDC;

public record ApiResponse<T>(
        int code,
        String message,
        @Nullable T data,
        String traceId,
        @JsonInclude(JsonInclude.Include.NON_EMPTY) List<FieldIssue> errors) {

    public record FieldIssue(String field, String message) {}

    public static <T> ApiResponse<T> ok(T data) {
        return new ApiResponse<>(0, "操作成功", data, MDC.get("traceId"), List.of());
    }

    public static ApiResponse<Void> error(ApiError error) {
        return new ApiResponse<>(error.code, error.message, null, MDC.get("traceId"), List.of());
    }

    static ApiResponse<Void> invalid(List<FieldIssue> errors) {
        var error = ApiError.VALIDATION_FAILED;
        return new ApiResponse<>(error.code, error.message, null, MDC.get("traceId"), errors);
    }
}
