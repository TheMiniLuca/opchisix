package io.github.theminiluca.opchisix;

import io.github.theminiluca.opchisix.domain.Role;
import io.github.theminiluca.opchisix.domain.User;
import io.github.theminiluca.opchisix.domain.UserRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.CommandLineRunner;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.util.Optional;

@Component
public class AdminOpRunner implements CommandLineRunner {

    private static final Logger log = LoggerFactory.getLogger(AdminOpRunner.class);

    private final UserRepository userRepository;

    /**
     * 사용 예시:
     *   ./gradlew.bat bootRun --args="--admin.op=<uuid_or_email>"
     */
    @Value("${admin.op:}")
    private String adminOpTarget;

    public AdminOpRunner(UserRepository userRepository) {
        this.userRepository = userRepository;
    }

    @Override
    @Transactional
    public void run(String... args) {
        if (adminOpTarget == null || adminOpTarget.isBlank()) {
            return; // no op requested
        }
        String target = adminOpTarget.trim();
        Optional<User> user = userRepository.findByUuid(target);
        if (user.isEmpty()) {
            user = userRepository.findByEmail(target);
        }

        if (user.isEmpty()) {
            log.warn("ADMIN grant skipped: user not found for '{}'", target);
            return;
        }

        User u = user.get();
        u.setRole(Role.ADMIN);
        userRepository.save(u);
        log.info("Granted ADMIN to user uuid={} email={}", u.getUuid(), u.getEmail());
    }
}




