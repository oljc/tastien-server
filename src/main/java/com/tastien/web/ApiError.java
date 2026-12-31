package com.tastien.web;

import org.springframework.http.HttpStatus;

/** 业务码独立于 HTTP 状态，控制器和安全过滤器共用同一份映射。 */
public enum ApiError {
    UNREADABLE_REQUEST(HttpStatus.BAD_REQUEST, 40001, "无法解析请求内容"),
    INVALID_CREDENTIALS(HttpStatus.UNAUTHORIZED, 40101, "账号或密码错误"),
    SESSION_EXPIRED(HttpStatus.UNAUTHORIZED, 40102, "登录状态已失效"),
    TOKEN_EXPIRED(HttpStatus.UNAUTHORIZED, 40103, "访问令牌已失效"),
    REFRESH_INVALID(HttpStatus.UNAUTHORIZED, 40104, "请重新登录"),
    INVALID_AUTHORIZATION(HttpStatus.BAD_REQUEST, 40013, "验证已失效，请重新开始"),
    INVALID_SMS(HttpStatus.BAD_REQUEST, 40012, "短信验证码错误或过期"),
    CONTEXT_CHANGED(HttpStatus.CONFLICT, 40901, "工作身份已变化，请刷新页面"),
    RESOURCE_CONFLICT(HttpStatus.CONFLICT, 40904, "资源已变更，请刷新后重试"),
    NOT_FOUND(HttpStatus.NOT_FOUND, 40401, "资源不可用"),
    CONFLICT(HttpStatus.CONFLICT, 40902, "账号或手机号不可用"),
    ACCESS_DENIED(HttpStatus.FORBIDDEN, 40301, "无权执行此操作"),
    BAD_SIGNATURE(HttpStatus.FORBIDDEN, 40302, "请求签名无效"),
    BAD_TIME(HttpStatus.BAD_REQUEST, 40014, "请校准设备时间"),
    REPLAY(HttpStatus.CONFLICT, 40903, "请求已提交"),
    UNSUPPORTED_MEDIA_TYPE(HttpStatus.UNSUPPORTED_MEDIA_TYPE, 41501, "请使用 JSON 请求"),
    VALIDATION_FAILED(HttpStatus.UNPROCESSABLE_CONTENT, 42201, "请求参数校验失败"),
    INVALID_CAPTCHA(HttpStatus.UNPROCESSABLE_CONTENT, 42202, "验证码错误或已失效"),
    RATE_LIMITED(HttpStatus.TOO_MANY_REQUESTS, 42901, "请求过于频繁，请稍后重试"),
    INTERNAL_ERROR(HttpStatus.INTERNAL_SERVER_ERROR, 50001, "服务内部错误"),
    REPLAY_UNAVAILABLE(HttpStatus.SERVICE_UNAVAILABLE, 50302, "暂时无法校验请求，请稍后重试"),
    SESSION_UNAVAILABLE(HttpStatus.SERVICE_UNAVAILABLE, 50301, "暂时无法校验登录状态");

    public final HttpStatus status;
    final int code;
    final String message;

    ApiError(HttpStatus status, int code, String message) {
        this.status = status;
        this.code = code;
        this.message = message;
    }
}
