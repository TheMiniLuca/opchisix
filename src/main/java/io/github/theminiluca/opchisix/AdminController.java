package io.github.theminiluca.opchisix;

import io.github.theminiluca.opchisix.domain.Role;
import io.github.theminiluca.opchisix.domain.User;
import io.github.theminiluca.opchisix.domain.UserRepository;
import com.google.gson.Gson;
import com.google.gson.annotations.SerializedName;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Profile;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;
import org.springframework.transaction.annotation.Transactional;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

@RestController
@Profile("dev")
public class AdminController {

    private static final Logger logger = LoggerFactory.getLogger(AdminController.class);

    private final UserRepository userRepository;
    private final String opSecret;
    // Key: User UUID, Value: OTP Code
    private final Map<String, String> otpStore = new ConcurrentHashMap<>();
    private final SecureRandom random = new SecureRandom();

    public AdminController(UserRepository userRepository,
                           @Value("${admin.op.secret:}") String opSecret) {
        this.userRepository = userRepository;
        this.opSecret = opSecret;
    }

    @GetMapping(value = "/opme", produces = "text/html")
    public org.springframework.web.servlet.view.RedirectView opMePage() {
        logger.debug("Serving opme page");
        return new org.springframework.web.servlet.view.RedirectView("/opme.html");
    }

    /**
     * [Step 1] Request OTP
     * Validates the Secret Key and generates a temporary OTP logged to the console (and logger).
     */
    @PostMapping("/opme/request")
    public ResponseEntity<String> requestOtp(@RequestHeader(name = "X-OP-SECRET", required = false) String secretHeader,
                                             @RequestParam(name = "secret", required = false) String secretParam,
                                             Authentication authentication) {
        logger.info("OTP Request received");

        if (authentication == null) {
            logger.warn("OTP Request failed: Unauthorized (No login)");
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body("Login required");
        }

        // 1. Validate Secret Key
        String effectiveSecret = resolveSecret();
        if (effectiveSecret == null || effectiveSecret.isBlank()) {
            logger.error("OTP Request failed: Server misconfiguration (op secret not set)");
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                    .body("Server misconfiguration: op secret not set");
        }
        String provided = (secretHeader != null && !secretHeader.isBlank()) ? secretHeader : secretParam;
        if (provided == null || !effectiveSecret.equals(provided)) {
            logger.warn("OTP Request failed: Invalid Secret Key provided");
            return ResponseEntity.status(HttpStatus.FORBIDDEN).body("Invalid Secret Key");
        }

        // 2. Resolve User
        Optional<User> userOpt = resolveUser(authentication);
        if (userOpt.isEmpty()) {
            logger.warn("OTP Request failed: User not found in DB");
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body("User not found in DB");
        }
        User user = userOpt.get();

        // 3. Generate OTP
        String otp = String.format("%06d", random.nextInt(1000000));
        otpStore.put(user.getUuid(), otp);

        // 4. Log to Console (and Logger)
        logger.info("###################################################");
        logger.info("# [ADMIN-OTP] User: {} ({})", user.getNickname(), user.getEmail());
        logger.info("# [ADMIN-OTP] Code: {}", otp);
        logger.info("###################################################");

        System.out.println("###################################################");
        System.out.println("# [ADMIN-OTP] User: " + user.getNickname() + " (" + user.getEmail() + ")");
        System.out.println("# [ADMIN-OTP] Code: " + otp);
        System.out.println("###################################################");

        return ResponseEntity.ok("OTP Generated. Check server console.");
    }

    /**
     * [Step 2] Verify OTP
     * Validates the OTP and grants ADMIN role.
     */
    @PostMapping("/opme/verify")
    @Transactional
    public ResponseEntity<String> verifyOtp(@RequestParam("otp") String otp,
                                            Authentication authentication) {
        logger.info("OTP Verify request received");

        if (authentication == null) {
            logger.warn("OTP Verify failed: Unauthorized");
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body("Login required");
        }

        // 1. Resolve User
        Optional<User> userOpt = resolveUser(authentication);
        if (userOpt.isEmpty()) {
            logger.warn("OTP Verify failed: User not found");
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body("User not found");
        }
        User user = userOpt.get();

        // 2. Check OTP
        String storedOtp = otpStore.get(user.getUuid());
        if (storedOtp == null) {
            logger.warn("OTP Verify failed: No OTP found for user {}", user.getEmail());
            return ResponseEntity.status(HttpStatus.BAD_REQUEST).body("No OTP request found. Try Step 1 again.");
        }
        if (!storedOtp.equals(otp)) {
            logger.warn("OTP Verify failed: Invalid token for user {}", user.getEmail());
            return ResponseEntity.status(HttpStatus.FORBIDDEN).body("Invalid OTP Code.");
        }

        // 3. Grant Admin
        user.setRole(Role.ADMIN);
        userRepository.save(user);
        otpStore.remove(user.getUuid()); // One-time use

        logger.info("Success! User {} is now ADMIN.", user.getEmail());
        return ResponseEntity.ok("Success! You are now ADMIN. Please re-login to apply changes.");
    }


    /**
     * Helper methods (Same as before)
     */
    private String resolveSecret() {
        if (opSecret != null && !opSecret.isBlank()) {
            return opSecret;
        }
        try {
            Path path = Path.of("secret/google-oauth.json");
            if (!Files.exists(path)) return null;
            try (var reader = Files.newBufferedReader(path)) {
                GoogleSecret secret = new Gson().fromJson(reader, GoogleSecret.class);
                if (secret == null || secret.web == null) return null;
                return secret.web.clientSecret;
            }
        } catch (IOException e) {
            logger.error("Failed to read google-oauth.json", e);
            return null;
        }
    }

    private Optional<User> resolveUser(Authentication authentication) {
        if (authentication instanceof OAuth2AuthenticationToken oauth) {
            var attrs = oauth.getPrincipal().getAttributes();
            
            // 1. Try by UUID (app_user_id)
            String uuid = asString(attrs.get("app_user_id"));
            if (uuid != null) {
                return Optional.of(userRepository.findByUuid(uuid)
                        .orElseGet(() -> createUser(uuid, attrs, oauth.getAuthorizedClientRegistrationId(), asString(attrs.get("sub")))));
            }

            // 2. Try by Email
            String email = asString(attrs.get("email"));
            if (email != null) {
                return Optional.of(userRepository.findByEmail(email)
                        .orElseGet(() -> createUser(null, attrs, oauth.getAuthorizedClientRegistrationId(), asString(attrs.get("sub")))));
            }
            
            // 3. Try by Provider ID
            String providerId = asString(attrs.get("sub"));
            String provider = oauth.getAuthorizedClientRegistrationId();
            if (provider != null && providerId != null) {
                return Optional.of(userRepository.findByProviderAndProviderId(provider, providerId)
                        .orElseGet(() -> createUser(null, attrs, provider, providerId)));
            }
        } else {
             String uuid = authentication.getName();
            if (uuid != null) {
                return userRepository.findByUuid(uuid);
            }
        }
        return Optional.empty();
    }

    private User createUser(String uuid, Map<String, Object> attrs, String provider, String providerId) {
        User user = new User();
        user.setUuid(uuid != null ? uuid : java.util.UUID.randomUUID().toString());
        user.setEmail(asString(attrs.get("email")));
        if (user.getEmail() == null) user.setEmail("unknown@example.com"); // Fallback
        
        user.setDisplayName(asString(attrs.get("name")));
        if (user.getDisplayName() == null) user.setDisplayName("User");

        user.setProvider(provider != null ? provider : "unknown");
        user.setProviderId(providerId != null ? providerId : "unknown");
        
        user.setRole(Role.USER);
        User saved = userRepository.save(user);
        logger.info("New User created via AdminController logic: {} ({})", saved.getEmail(), saved.getUuid());
        return saved;
    }

    private String asString(Object o) {
        return o == null ? null : o.toString();
    }

    private static class GoogleSecret {
        Web web;
        private static class Web {
            @SerializedName("client_secret")
            String clientSecret;
        }
    }
}
