package com.tastien.web;

import java.util.Objects;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.HttpMediaTypeNotSupportedException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

@RestControllerAdvice
class ApiExceptionHandler {
    private static final Logger log = LoggerFactory.getLogger(ApiExceptionHandler.class);

    @ExceptionHandler
    ResponseEntity<?> failure(ApiFailure failure) {
        if (failure.data != null) {
            var base = ApiResponse.error(failure.error);
            return ResponseEntity.status(failure.error.status)
                    .body(
                            new ApiResponse<>(
                                    base.code(),
                                    base.message(),
                                    failure.data,
                                    base.traceId(),
                                    base.errors()));
        }
        return respond(failure.error);
    }

    private ResponseEntity<ApiResponse<Void>> respond(ApiError error) {
        var response = ResponseEntity.status(error.status);
        if (error == ApiError.RATE_LIMITED) {
            response.header(HttpHeaders.RETRY_AFTER, "60");
        }
        return response.body(ApiResponse.error(error));
    }

    @ExceptionHandler
    ResponseEntity<ApiResponse<Void>> invalid(MethodArgumentNotValidException error) {
        var issues =
                error.getFieldErrors().stream()
                        .map(field ->
                                new ApiResponse.FieldIssue(
                                        field.getField(),
                                        Objects.requireNonNullElse(
                                                field.getDefaultMessage(), "参数无效")))
                        .distinct()
                        .toList();
        return ResponseEntity.status(ApiError.VALIDATION_FAILED.status)
                .body(ApiResponse.invalid(issues));
    }

    @ExceptionHandler(org.springframework.dao.DuplicateKeyException.class)
    ResponseEntity<ApiResponse<Void>> duplicate() {
        return respond(ApiError.CONFLICT);
    }

    @ExceptionHandler(HttpMessageNotReadableException.class)
    ResponseEntity<ApiResponse<Void>> unreadable() {
        return respond(ApiError.UNREADABLE_REQUEST);
    }

    @ExceptionHandler(HttpMediaTypeNotSupportedException.class)
    ResponseEntity<ApiResponse<Void>> contentType() {
        return respond(ApiError.UNSUPPORTED_MEDIA_TYPE);
    }

    @ExceptionHandler
    ResponseEntity<ApiResponse<Void>> unexpected(Exception error) {
        var result = respond(ApiError.INTERNAL_ERROR);
        log.error("Request {} failed ({})", result.getBody().traceId(), error.getClass().getName());
        return result;
    }
}
