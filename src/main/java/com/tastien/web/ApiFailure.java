package com.tastien.web;

public final class ApiFailure extends RuntimeException {
    public final ApiError error;

    public final Object data;

    public ApiFailure(ApiError error) {
        this(error, null);
    }

    public ApiFailure(ApiError error, Object data) {
        super(error.message);
        this.error = error;
        this.data = data;
    }
}
