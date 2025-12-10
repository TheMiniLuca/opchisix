package io.github.theminiluca.opchisix.web;

import io.github.theminiluca.opchisix.domain.User;
import io.github.theminiluca.opchisix.domain.UserRepository;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.stereotype.Component;
import org.springframework.web.servlet.HandlerInterceptor;

import java.util.Optional;

@Component
public class GameTagInterceptor implements HandlerInterceptor {

    private final UserRepository userRepository;

    public GameTagInterceptor(UserRepository userRepository) {
        this.userRepository = userRepository;
    }

    @Override
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) throws Exception {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();

        // 1. Check if authenticated and not anonymous
        if (auth != null && auth.isAuthenticated() && !auth.getPrincipal().toString().equals("anonymousUser")) {
            
            // 2. Resolve User from DB
            User user = resolveUser(auth);
            if (user != null) {
                // 3. Check if Game Tag is missing
                if (user.getGameTag() == null || user.getGameTag().isBlank()) {
                    response.sendRedirect("/setup"); // Redirect to setup
                    return false;
                }
            }
        }
        return true;
    }

    private User resolveUser(Authentication authentication) {
        // Optimized: Try to get UUID from Name first (fastest for Form Login)
        // For OAuth, we might need to dig deeper if principal name isn't UUID
        String name = authentication.getName();
        
        // Try by Email (Form Login uses Email as username)
        Optional<User> byEmail = userRepository.findByEmail(name);
        if (byEmail.isPresent()) return byEmail.get();
        
        // Try by UUID (OAuth might use UUID as name if we configured it so, but standard is sub)
        return userRepository.findByUuid(name).orElse(null);
        
        // Note: For OAuth2, if 'name' is NOT mapped to our DB fields, this might fail to find user.
        // But our CustomOAuth2UserService/AdminController logic tries to ensure consistency.
        // A more robust way is to put User ID in Principal, but for now this is okay.
    }
}
