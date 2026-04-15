package com.demo;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.web.bind.annotation.*;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Intentionally leaky backend service for LeakShield demonstration.
 *
 * This app simulates common real-world mistakes that cause secrets to appear
 * in HTTP responses. LeakShield sits in front of this app and intercepts
 * these responses before they reach clients.
 *
 * WARNING: Never deploy this in production. It is for demo purposes only.
 */
@SpringBootApplication
@RestController
public class LeakyApp {

    public static void main(String[] args) {
        SpringApplication.run(LeakyApp.class, args);
    }

    /** Simulates a debug endpoint that leaks environment variables. */
    @GetMapping("/debug/env")
    public Map<String, String> debugEnv() {
        Map<String, String> env = new HashMap<>();
        env.put("DB_URL", "postgres://admin:super_secret_password@prod-db.internal:5432/production");
        env.put("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE");
        env.put("AWS_SECRET_ACCESS_KEY", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY");
        env.put("STRIPE_SECRET_KEY", "sk_live_" + "abcdefghijklmnopqrstuvwx");
        env.put("APP_VERSION", "1.2.3");
        return env;
    }

    /** Simulates an error handler that leaks connection strings. */
    @GetMapping("/api/data")
    public Map<String, Object> getData(@RequestParam(defaultValue = "false") boolean fail) {
        if (fail) {
            Map<String, Object> error = new HashMap<>();
            error.put("error", "Database connection failed");
            error.put("detail", "Unable to connect: postgres://app:db_password_123@db:5432/myapp");
            error.put("stacktrace", "com.example.DataService.connect(DataService.java:42)");
            return error;
        }
        return Map.of("users", List.of("alice", "bob"), "count", 2);
    }

    /** Simulates serialization accidentally exposing config objects. */
    @GetMapping("/api/config")
    public Map<String, Object> getConfig() {
        Map<String, Object> config = new HashMap<>();
        config.put("app.name", "MyApp");
        config.put("app.version", "2.0.0");
        // Accidentally included sensitive config
        config.put("github.token", "ghp_abcdefghijklmnopqrstuvwxyzABCDE12345F");
        config.put("slack.webhook", "https://hooks.slack.com/" + "services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX");
        return config;
    }

    /** Simulates a response that includes PII. */
    @GetMapping("/api/users/{id}")
    public Map<String, Object> getUser(@PathVariable int id) {
        Map<String, Object> user = new HashMap<>();
        user.put("id", id);
        user.put("name", "John Doe");
        user.put("email", "john.doe@example.com");
        // Accidentally exposed SSN
        user.put("ssn", "123-45-6789");
        user.put("credit_card", "4532015112830366");
        return user;
    }

    /** Clean endpoint — LeakShield should pass this through. */
    @GetMapping("/api/health")
    public Map<String, String> health() {
        return Map.of("status", "UP", "version", "1.0.0");
    }
}
