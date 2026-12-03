package kz.security.secureauthsystem.service;

import kz.security.secureauthsystem.model.AuditLog;
import kz.security.secureauthsystem.model.User;
import kz.security.secureauthsystem.repository.AuditLogRepository;
import kz.security.secureauthsystem.repository.UserRepository;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.List;

@Service
public class AuthService {
    public static final int MAX_FAILED_ATTEMPTS = 3;
    private static final long LOCK_TIME_MINUTES = 15;

    private final UserRepository userRepository;
    private final AuditLogRepository auditLogRepository;
    private final PasswordEncoder passwordEncoder;

    public AuthService(UserRepository userRepository, AuditLogRepository auditLogRepository, PasswordEncoder passwordEncoder) {
        this.userRepository = userRepository;
        this.auditLogRepository = auditLogRepository;
        this.passwordEncoder = passwordEncoder;
    }

    public String register(String username, String rawPassword) {
        if (username == null || username.isBlank() || rawPassword == null || rawPassword.length() < 8) {
            throw new IllegalArgumentException("Логин бос болмауы керек және пароль кемінде 8 таңбадан тұруы тиіс");
        }
        if (userRepository.findByUsername(username).isPresent()) {
            throw new IllegalArgumentException("Бұл пайдаланушы аты бос емес");
        }

        User user = new User();
        user.setUsername(username);
        user.setPassword(passwordEncoder.encode(rawPassword));
        userRepository.save(user);

        auditLogRepository.save(new AuditLog(username, "REGISTER", "Пайдаланушы сәтті тіркелді"));
        return "Тіркелу сәтті аяқталды";
    }

    public String login(String username, String rawPassword) {
        User user = userRepository.findByUsername(username).orElse(null);
        if (user == null) {
            auditLogRepository.save(new AuditLog(username, "LOGIN_FAILED", "Белгісіз пайдаланушы"));
            throw new SecurityException("Логин немесе пароль қате");
        }

        if (!user.isAccountNonLocked()) {
            if (unlockWhenTimeExpired(user)) {
                auditLogRepository.save(new AuditLog(username, "ACCOUNT_UNLOCKED", "Бұғаттау уақыты аяқталды"));
            } else {
                auditLogRepository.save(new AuditLog(username, "LOGIN_BLOCKED", "Бұғатталған аккаунтқа кіру әрекеті"));
                throw new SecurityException("Аккаунт уақытша бұғатталған. 15 минуттан кейін қайталаңыз.");
            }
        }

        if (!passwordEncoder.matches(rawPassword, user.getPassword())) {
            increaseFailedAttempts(user);
            throw new SecurityException("Логин немесе пароль қате");
        }

        resetFailedAttempts(user);
        auditLogRepository.save(new AuditLog(username, "LOGIN_SUCCESS", "Жүйеге сәтті кірді"));
        return "Қош келдіңіз, " + username + "!";
    }

    private void increaseFailedAttempts(User user) {
        int newFailAttempts = user.getFailedAttempts() + 1;
        user.setFailedAttempts(newFailAttempts);

        if (newFailAttempts >= MAX_FAILED_ATTEMPTS) {
            user.setAccountNonLocked(false);
            user.setLockTime(LocalDateTime.now());
            auditLogRepository.save(new AuditLog(user.getUsername(), "ACCOUNT_LOCKED", "3 сәтсіз әрекеттен кейін бұғатталды"));
        } else {
            auditLogRepository.save(new AuditLog(user.getUsername(), "LOGIN_FAILED", "Қате пароль. Әрекет: " + newFailAttempts));
        }
        userRepository.save(user);
    }

    private void resetFailedAttempts(User user) {
        user.setFailedAttempts(0);
        user.setAccountNonLocked(true);
        user.setLockTime(null);
        userRepository.save(user);
    }

    public boolean unlockWhenTimeExpired(User user) {
        if (user.getLockTime() == null) return true;
        long minutesPassed = Duration.between(user.getLockTime(), LocalDateTime.now()).toMinutes();
        if (minutesPassed >= LOCK_TIME_MINUTES) {
            resetFailedAttempts(user);
            return true;
        }
        return false;
    }

    public List<AuditLog> getLogs(String username) {
        return auditLogRepository.findByUsernameOrderByTimestampDesc(username);
    }
}
