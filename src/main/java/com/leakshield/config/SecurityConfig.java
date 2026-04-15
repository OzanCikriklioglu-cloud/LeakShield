package com.leakshield.config;

import com.leakshield.demo.DemoJwtService;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Primary;
import org.springframework.core.convert.converter.Converter;
import org.springframework.http.HttpMethod;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.config.annotation.web.reactive.EnableWebFluxSecurity;
import org.springframework.security.config.web.server.ServerHttpSecurity;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.NimbusReactiveJwtDecoder;
import org.springframework.security.oauth2.jwt.ReactiveJwtDecoder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.security.oauth2.server.resource.authentication.ReactiveJwtAuthenticationConverterAdapter;
import org.springframework.security.web.server.SecurityWebFilterChain;
import reactor.core.publisher.Mono;

import java.util.Collection;
import java.util.List;

@Configuration
@EnableWebFluxSecurity
public class SecurityConfig {

    @Bean
    @Primary
    public ReactiveJwtDecoder jwtDecoder(
            DemoJwtService demoJwtService,
            @Value("${JWK_SET_URI:}") String jwkSetUri
    ) {
        if (jwkSetUri != null && !jwkSetUri.isBlank()) {
            return NimbusReactiveJwtDecoder.withJwkSetUri(jwkSetUri).build();
        }
        return NimbusReactiveJwtDecoder.withPublicKey(demoJwtService.publicKey())
                .signatureAlgorithm(SignatureAlgorithm.RS256)
                .build();
    }

    @Bean
    public SecurityWebFilterChain securityFilterChain(ServerHttpSecurity http) {
        return http
                .csrf(ServerHttpSecurity.CsrfSpec::disable)
                .authorizeExchange(exchanges -> exchanges
                        // Public endpoints
                        .pathMatchers("/", "/index.html", "/app.css", "/app.js").permitAll()
                        .pathMatchers("/demo/**").permitAll()
                        .pathMatchers("/.well-known/jwks.json").permitAll()
                        .pathMatchers("/actuator/health", "/actuator/info", "/actuator/prometheus").permitAll()
                        // Admin-only: rule and endpoint management
                        .pathMatchers(HttpMethod.POST, "/api/rules/**", "/api/endpoints/**").hasRole("ADMIN")
                        .pathMatchers(HttpMethod.PUT, "/api/rules/**", "/api/endpoints/**").hasRole("ADMIN")
                        .pathMatchers(HttpMethod.DELETE, "/api/rules/**", "/api/endpoints/**").hasRole("ADMIN")
                        // Analyst: read incidents + audit
                        .pathMatchers("/api/incidents/**", "/api/audit-log/**").hasAnyRole("ADMIN", "ANALYST")
                        .pathMatchers(HttpMethod.GET, "/api/rules/**", "/api/endpoints/**").hasAnyRole("ADMIN", "ANALYST")
                        // Proxy traffic: authenticated and validated via RS256 JWT
                        .pathMatchers("/proxy/**").authenticated()
                        .anyExchange().authenticated()
                )
                .oauth2ResourceServer(oauth2 -> oauth2
                        .jwt(jwt -> jwt.jwtAuthenticationConverter(jwtAuthenticationConverter()))
                )
                .build();
    }

    @Bean
    public Converter<Jwt, Mono<AbstractAuthenticationToken>> jwtAuthenticationConverter() {
        return new ReactiveJwtAuthenticationConverterAdapter(jwt -> {
            Collection<GrantedAuthority> authorities = ((List<?>) jwt.getClaims().getOrDefault("roles", List.of()))
                    .stream()
                    .map(String::valueOf)
                    .map(role -> new SimpleGrantedAuthority("ROLE_" + role))
                    .map(GrantedAuthority.class::cast)
                    .toList();
            return new JwtAuthenticationToken(jwt, authorities, jwt.getSubject());
        });
    }
}
