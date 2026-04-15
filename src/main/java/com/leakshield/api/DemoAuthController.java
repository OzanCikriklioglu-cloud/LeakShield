package com.leakshield.api;

import com.leakshield.demo.DemoJwtService;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
public class DemoAuthController {

    private final DemoJwtService demoJwtService;

    public DemoAuthController(DemoJwtService demoJwtService) {
        this.demoJwtService = demoJwtService;
    }

    @GetMapping("/.well-known/jwks.json")
    public Map<String, Object> jwks() {
        return demoJwtService.jwkSet();
    }
}
