package com.tastien.session;

import com.tastien.web.ApiError;
import com.tastien.web.ApiFailure;
import com.tastien.web.ApiResponse;
import jakarta.servlet.DispatcherType;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.AnonymousAuthenticationFilter;
import org.springframework.security.web.context.NullSecurityContextRepository;
import org.springframework.web.filter.OncePerRequestFilter;
import tools.jackson.databind.ObjectMapper;

@Configuration(proxyBeanMethods = false)
class SecurityConfiguration {
    @Bean
    SecurityFilterChain security(
            HttpSecurity http,
            SessionService identities,
            ObjectMapper json,
            RequestProof proof,
            SigningRegistration registrations) {
        http.csrf(AbstractHttpConfigurer::disable);
        return http.formLogin(AbstractHttpConfigurer::disable)
                .httpBasic(AbstractHttpConfigurer::disable)
                .logout(AbstractHttpConfigurer::disable)
                .requestCache(AbstractHttpConfigurer::disable)
                .securityContext(
                        c -> c.securityContextRepository(new NullSecurityContextRepository()))
                .addFilterBefore(
                        new CurrentSessionFilter(identities, json, proof, registrations),
                        AnonymousAuthenticationFilter.class)
                .authorizeHttpRequests(auth ->
                        auth.dispatcherTypeMatchers(DispatcherType.ASYNC)
                                .permitAll()
                                .requestMatchers("/actuator/health")
                                .permitAll()
                                .requestMatchers(RequestProof::bootstrap, RequestProof::anonymous)
                                .permitAll()
                                .requestMatchers(
                                        "/api/v1/auth/logout",
                                        "/api/v1/auth/verify",
                                        "/api/v1/me",
                                        "/api/v1/me/**",
                                        "/api/v1/admin/**",
                                        "/api/v1/stores",
                                        "/api/v1/stores/**",
                                        "/api/v1/dictionaries/*/items")
                                .authenticated()
                                .anyRequest()
                                .denyAll())
                .exceptionHandling(errors ->
                        errors.authenticationEntryPoint(
                                        (_, res, _) -> write(json, res, ApiError.SESSION_EXPIRED))
                                .accessDeniedHandler((_, res, ex) -> {
                                    write(json, res, ApiError.ACCESS_DENIED);
                                }))
                .build();
    }

    private static void write(ObjectMapper json, HttpServletResponse response, ApiError error)
            throws IOException {
        response.setStatus(error.status.value());
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        json.writeValue(response.getOutputStream(), ApiResponse.error(error));
    }

    private static final class CurrentSessionFilter extends OncePerRequestFilter {
        private final SessionService identities;
        private final ObjectMapper json;
        private final RequestProof proof;
        private final SigningRegistration registrations;

        CurrentSessionFilter(
                SessionService identities,
                ObjectMapper json,
                RequestProof proof,
                SigningRegistration registrations) {
            this.proof = proof;
            this.registrations = registrations;
            this.identities = identities;
            this.json = json;
        }

        @Override
        protected void doFilterInternal(
                HttpServletRequest request, HttpServletResponse response, FilterChain chain)
                throws IOException, ServletException {
            String path = request.getRequestURI();
            if (path.equals("/actuator/health") || RequestProof.bootstrap(request)) {
                chain.doFilter(request, response);
                return;
            }
            HttpServletRequest signed;
            try {
                boolean anonymous =
                        RequestProof.anonymous(request)
                                && request.getHeader("Authorization") == null;
                String stored =
                        anonymous ? registrations.resolve(request) : identities.signingKey(request);
                signed = proof.verify(request, stored);
                java.util.Optional.ofNullable(anonymous ? null : identities.resolve(request))
                        .ifPresent(me -> {
                            request.setAttribute("iam", me);
                            var authorities =
                                    me.permissions().stream()
                                            .map(SimpleGrantedAuthority::new)
                                            .toList();
                            var context = SecurityContextHolder.createEmptyContext();
                            context.setAuthentication(
                                    UsernamePasswordAuthenticationToken.authenticated(
                                            me, null, authorities));
                            SecurityContextHolder.setContext(context);
                        });
            } catch (ApiFailure e) {
                write(json, response, e.error);
                return;
            } catch (org.springframework.dao.DataAccessException
                    | org.springframework.transaction.TransactionException _) {
                write(json, response, ApiError.SESSION_UNAVAILABLE);
                return;
            }
            chain.doFilter(signed, response);
            Object routing =
                    request.getAttribute(
                            org.springframework.web.servlet.HandlerMapping
                                    .BEST_MATCHING_PATTERN_ATTRIBUTE);
            if (path.startsWith("/api/v1/admin/")
                    && !request.getMethod().equals("GET")
                    && (response.getStatus() == 403 || response.getStatus() >= 500)
                    && routing instanceof String route
                    && request.getAttribute("iam") instanceof SessionIdentity actor) {
                try {
                    identities.audit().operations().failure(actor, route, response.getStatus());
                } catch (org.springframework.dao.DataAccessException _) {
                    org.slf4j.LoggerFactory.getLogger(SecurityConfiguration.class)
                            .warn("Platform failure audit could not be appended");
                }
            }
        }
    }
}
