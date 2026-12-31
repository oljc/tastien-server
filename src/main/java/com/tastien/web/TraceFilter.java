package com.tastien.web;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.UUID;
import org.slf4j.LoggerFactory;
import org.slf4j.MDC;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.servlet.HandlerMapping;

@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 1)
class TraceFilter extends OncePerRequestFilter {
    @Override
    protected void doFilterInternal(
            HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String id = UUID.randomUUID().toString().replace("-", "");
        response.setHeader("X-Trace-Id", id);
        long start = System.nanoTime();
        try (var _ = MDC.putCloseable("traceId", id)) {
            try {
                chain.doFilter(request, response);
            } finally {
                if (request.getRequestURI().startsWith("/api/v1/")) {
                    var route =
                            request.getAttribute(HandlerMapping.BEST_MATCHING_PATTERN_ATTRIBUTE);
                    LoggerFactory.getLogger(TraceFilter.class)
                            .info(
                                    "method={} route={} status={} durationMs={} traceId={}",
                                    request.getMethod(),
                                    route == null ? "unmatched" : route,
                                    response.getStatus(),
                                    (System.nanoTime() - start) / 1_000_000,
                                    id);
                }
            }
        }
    }
}
