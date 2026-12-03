package kz.security.secureauthsystem;

import kz.security.secureauthsystem.model.User;
import kz.security.secureauthsystem.repository.AuditLogRepository;
import kz.security.secureauthsystem.repository.UserRepository;
import kz.security.secureauthsystem.service.AuthService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.time.LocalDateTime;

import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest
class AuthServiceTest {

    @Autowired private AuthService authService;
    @Autowired private UserRepository userRepository;
    @Autowired private AuditLogRepository auditLogRepository;
    @Autowired private PasswordEncoder passwordEncoder;

    @BeforeEach
    void setUp() {
        auditLogRepository.deleteAll();
        userRepository.deleteAll();
    }

    @Test
    void test01_RegisterSuccess() {
        String res = authService.register("sanjar", "StrongPass123");
        assertEquals("Тіркелу сәтті аяқталды", res);
    }

    @Test
    void test02_PasswordIsHashedWithBCrypt() {
        authService.register("sanjar", "StrongPass123");
        User user = userRepository.findByUsername("sanjar").orElseThrow();
        assertNotEquals("StrongPass123", user.getPassword());
        assertTrue(user.getPassword().startsWith("$2a$"));
        assertTrue(passwordEncoder.matches("StrongPass123", user.getPassword()));
    }

    @Test
    void test03_DuplicateUsernameThrowsException() {
        authService.register("sanjar", "StrongPass123");
        assertThrows(IllegalArgumentException.class, () -> authService.register("sanjar", "AnotherPass123"));
    }

    @Test
    void test04_ShortPasswordThrowsException() {
        assertThrows(IllegalArgumentException.class, () -> authService.register("sanjar", "123"));
    }

    @Test
    void test05_BlankUsernameThrowsException() {
        assertThrows(IllegalArgumentException.class, () -> authService.register("", "StrongPass123"));
    }

    @Test
    void test06_LoginSuccess() {
        authService.register("sanjar", "StrongPass123");
        String res = authService.login("sanjar", "StrongPass123");
        assertTrue(res.contains("Қош келдіңіз"));
    }

    @Test
    void test07_LoginWrongPasswordIncrementsAttempts() {
        authService.register("sanjar", "StrongPass123");
        assertThrows(SecurityException.class, () -> authService.login("sanjar", "WrongPass"));
        User user = userRepository.findByUsername("sanjar").orElseThrow();
        assertEquals(1, user.getFailedAttempts());
    }

    @Test
    void test08_AccountLocksAfterThreeFailedAttempts() {
        authService.register("sanjar", "StrongPass123");
        for (int i = 0; i < 3; i++) {
            assertThrows(SecurityException.class, () -> authService.login("sanjar", "WrongPass"));
        }
        User user = userRepository.findByUsername("sanjar").orElseThrow();
        assertFalse(user.isAccountNonLocked());
    }

    @Test
    void test09_LockedAccountRejectsCorrectPassword() {
        authService.register("sanjar", "StrongPass123");
        for (int i = 0; i < 3; i++) {
            assertThrows(SecurityException.class, () -> authService.login("sanjar", "WrongPass"));
        }
        SecurityException ex = assertThrows(SecurityException.class, () -> authService.login("sanjar", "StrongPass123"));
        assertTrue(ex.getMessage().contains("бұғатталған"));
    }

    @Test
    void test10_AuditLogsAreRecordedProperly() {
        authService.register("sanjar", "StrongPass123");
        authService.login("sanjar", "StrongPass123");
        assertEquals(2, authService.getLogs("sanjar").size());
    }

    @Test
    void test11_AccountUnlocksAfterLockDurationExpires() {
        authService.register("sanjar", "StrongPass123");
        User user = userRepository.findByUsername("sanjar").orElseThrow();
        user.setAccountNonLocked(false);
        user.setLockTime(LocalDateTime.now().minusMinutes(20));
        userRepository.save(user);

        String res = authService.login("sanjar", "StrongPass123");
        assertTrue(res.contains("Қош келдіңіз"));
    }
}
