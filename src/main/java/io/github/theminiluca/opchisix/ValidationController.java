package io.github.theminiluca.opchisix;

import io.github.theminiluca.opchisix.domain.UserRepository;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
public class ValidationController {

    private final UserRepository userRepository;

    public ValidationController(UserRepository userRepository) {
        this.userRepository = userRepository;
    }

    @GetMapping("/api/check-email")
    public ResponseEntity<Map<String, Boolean>> checkEmail(@RequestParam("email") String email) {
        boolean exists = userRepository.findByEmail(email).isPresent();
        return ResponseEntity.ok(Map.of("exists", exists));
    }
}
