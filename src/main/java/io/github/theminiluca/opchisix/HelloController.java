package io.github.theminiluca.opchisix;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;

@Controller
public class HelloController {

    private static final Logger logger = LoggerFactory.getLogger(HelloController.class);

    @GetMapping("/")
    public String home(Authentication authentication, Model model) {
        if (authentication != null && authentication.isAuthenticated()) {
            String name = extractDisplayName(authentication);
            model.addAttribute("authenticated", true);
            model.addAttribute("name", name);
            model.addAttribute("role", extractRole(authentication));
            
            logger.info("User visited home: {}", name);
        } else {
            model.addAttribute("authenticated", false);
        }
        return "index"; // index.html from templates
    }



    private String extractDisplayName(Authentication authentication) {
        if (authentication instanceof OAuth2AuthenticationToken oauth) {
            var attrs = oauth.getPrincipal().getAttributes();
            Object name = attrs.getOrDefault("name", attrs.get("email"));
            return name != null ? name.toString() : "User";
        }
        return authentication.getName();
    }

    private String extractRole(Authentication authentication) {
        return authentication.getAuthorities().stream()
                .anyMatch(a -> a.getAuthority().equals("ROLE_ADMIN")) ? "ADMIN" : "USER";
    }
}

