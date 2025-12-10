package io.github.theminiluca.opchisix;

import io.github.theminiluca.opchisix.domain.User;
import io.github.theminiluca.opchisix.domain.UserRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Controller;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;

import java.util.Optional;

@Controller
public class SetupController {

    private static final Logger logger = LoggerFactory.getLogger(SetupController.class);
    private final UserRepository userRepository;

    public SetupController(UserRepository userRepository) {
        this.userRepository = userRepository;
    }

    @GetMapping("/setup")
    public String setupPage(Authentication auth) {
        logger.debug("Accessing setup-gametag page");
        if (auth == null) return "redirect:/login";
        return "setup-gametag"; // setup-gametag.html
    }

    @PostMapping("/setup")
    @Transactional
    public String submitSetup(@RequestParam("gameTag") String gameTag, Authentication auth, Model model) {
        if (auth == null) {
            logger.warn("Setup GameTag failed: Unauthorized");
            return "redirect:/login";
        }

        User user = resolveUser(auth);
        if (user == null) {
             logger.warn("Setup GameTag failed: User not resolved");
             return "redirect:/login";
        }

        if (user.getGameTag() != null && !user.getGameTag().isBlank()) {
            logger.info("User {} already has gametag {}, redirecting.", user.getEmail(), user.getGameTag());
            return "redirect:/"; // Already set
        }

        if (gameTag == null || gameTag.length() < 3) {
            logger.warn("Setup GameTag failed: Invalid length for user {}. Input: {}", user.getEmail(), gameTag);
            model.addAttribute("error", "Game Tag must be at least 3 characters.");
            return "setup-gametag";
        }

        user.setGameTag(gameTag);
        if ("User".equals(user.getDisplayName())) {
            user.setDisplayName(gameTag);
        }

        userRepository.save(user);
        logger.info("Game Tag set for user {}: {}", user.getEmail(), gameTag);

        return "redirect:/";
    }

    private User resolveUser(Authentication authentication) {
        String name = authentication.getName();
        Optional<User> byEmail = userRepository.findByEmail(name);
        if (byEmail.isPresent()) return byEmail.get();
        return userRepository.findByUuid(name).orElse(null);
    }
}
