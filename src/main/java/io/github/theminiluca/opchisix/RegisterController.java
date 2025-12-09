package io.github.theminiluca.opchisix;

import io.github.theminiluca.opchisix.domain.User;
import io.github.theminiluca.opchisix.domain.UserRepository;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.transaction.annotation.Transactional;

import java.util.Optional;

@RestController
public class RegisterController {

    private final UserRepository userRepository;

    public RegisterController(UserRepository userRepository) {
        this.userRepository = userRepository;
    }

    @GetMapping("/register")
    public org.springframework.web.servlet.view.RedirectView registerPage() {
        return new org.springframework.web.servlet.view.RedirectView("/register.html");
    }

    @PostMapping("/register")
    @Transactional
    public ResponseEntity<String> register(
            @RequestParam(name = "nickname", required = false) String nickname,
            @RequestParam(name = "gametag", required = false) String gameTag,
            Authentication authentication
    ) {
        if (authentication == null) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body("login required");
        }

        Optional<User> userOpt = resolveUser(authentication);
        if (userOpt.isEmpty()) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body("user not found (re-login)");
        }

        User user = userOpt.get();
        if (nickname != null && !nickname.isBlank()) {
            user.setNickname(nickname.trim());
        }
        if (gameTag != null && !gameTag.isBlank()) {
            user.setGameTag(gameTag.trim());
        }
        userRepository.save(user);

        return ResponseEntity.ok("profile updated");
    }

    private Optional<User> resolveUser(Authentication authentication) {
        if (authentication instanceof OAuth2AuthenticationToken oauth) {
            var attrs = oauth.getPrincipal().getAttributes();
            String uuid = asString(attrs.get("app_user_id"));
            if (uuid != null) {
                var byUuid = userRepository.findByUuid(uuid);
                if (byUuid.isPresent()) return byUuid;
            }
            String email = asString(attrs.get("email"));
            if (email != null) {
                var byEmail = userRepository.findByEmail(email);
                if (byEmail.isPresent()) return byEmail;
            }
            String providerId = asString(attrs.get("sub"));
            String provider = oauth.getAuthorizedClientRegistrationId();
            if (provider != null && providerId != null) {
                var byProvider = userRepository.findByProviderAndProviderId(provider, providerId);
                if (byProvider.isPresent()) return byProvider;
            }
        }
        return Optional.empty();
    }

    private String asString(Object o) {
        return o == null ? null : o.toString();
    }
}

