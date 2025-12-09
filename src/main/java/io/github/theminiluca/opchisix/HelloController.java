package io.github.theminiluca.opchisix;

import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class HelloController {

    @GetMapping("/")
    public String home(Authentication authentication) {
        if (authentication == null) {
            return "게스트님 환영합니다";
        }
        String displayName = extractDisplayName(authentication);
        return displayName + "님 환영합니다";
    }

    @GetMapping("/hello")
    public String hello() {
        return "Hello World!";
    }

    @GetMapping("/me")
    public Object me(Authentication authentication) {
        return authentication;
    }

    private String extractDisplayName(Authentication authentication) {
        if (authentication instanceof OAuth2AuthenticationToken oauth) {
            var attrs = oauth.getPrincipal().getAttributes();
            // prefer name, then email, otherwise fall back to principal name
            Object name = attrs.getOrDefault("name", attrs.get("email"));
            if (name != null) {
                return name.toString();
            }
        }
        return authentication.getName();
    }
}

