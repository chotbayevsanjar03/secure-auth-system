package kz.security.secureauthsystem.controller;

import kz.security.secureauthsystem.model.AuditLog;
import kz.security.secureauthsystem.service.AuthService;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/auth")
public class AuthController {

    private final AuthService authService;

    public AuthController(AuthService authService) {
        this.authService = authService;
    }

    @PostMapping("/register")
    public ResponseEntity<?> register(@RequestBody Map<String, String> req) {
        try {
            String msg = authService.register(req.get("username"), req.get("password"));
            return ResponseEntity.ok(Map.of("message", msg));
        } catch (IllegalArgumentException e) {
            return ResponseEntity.badRequest().body(Map.of("error", e.getMessage()));
        }
    }

    @PostMapping("/login")
    public ResponseEntity<?> login(@RequestBody Map<String, String> req) {
        try {
            String msg = authService.login(req.get("username"), req.get("password"));
            return ResponseEntity.ok(Map.of("message", msg));
        } catch (SecurityException e) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("error", e.getMessage()));
        }
    }

    @GetMapping("/logs/{username}")
    public ResponseEntity<List<AuditLog>> getUserLogs(@PathVariable String username) {
        return ResponseEntity.ok(authService.getLogs(username));
    }
}
