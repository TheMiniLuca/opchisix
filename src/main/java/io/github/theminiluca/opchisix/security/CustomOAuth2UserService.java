package io.github.theminiluca.opchisix.security;

import io.github.theminiluca.opchisix.domain.Role;
import io.github.theminiluca.opchisix.domain.User;
import io.github.theminiluca.opchisix.domain.UserRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.client.userinfo.DefaultOAuth2UserService;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserRequest;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserService;
import org.springframework.security.oauth2.core.user.DefaultOAuth2User;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.*;
import java.util.UUID;

@Service
public class CustomOAuth2UserService implements OAuth2UserService<OAuth2UserRequest, OAuth2User> {

    private static final Logger logger = LoggerFactory.getLogger(CustomOAuth2UserService.class);

    private final UserRepository userRepository;
    private final DefaultOAuth2UserService delegate = new DefaultOAuth2UserService();

    public CustomOAuth2UserService(UserRepository userRepository) {
        this.userRepository = userRepository;
    }

    @Override
    @Transactional
    public OAuth2User loadUser(OAuth2UserRequest userRequest) {
        OAuth2User oauthUser = delegate.loadUser(userRequest);

        String provider = userRequest.getClientRegistration().getRegistrationId(); // "google"
        Map<String, Object> attrs = oauthUser.getAttributes();

        // Google: sub, name, email
        String providerId = getAttr(attrs, "sub");
        String email = getAttr(attrs, "email");
        String name = getAttr(attrs, "name", email);

        logger.debug("OAuth Login Attempt: Provider={}, Email={}", provider, email);

        User user = userRepository.findByProviderAndProviderId(provider, providerId)
                .orElseGet(() -> {
                    logger.info("New OAuth User detected. Creating account. Provider={}, Email={}", provider, email);
                    User u = new User();
                    u.setProvider(provider);
                    u.setProviderId(providerId);
                    u.setRole(Role.USER);
                    u.setUuid(UUID.randomUUID().toString());
                    return u;
                });
        
        // Log if we are updating basic info
        if (!Objects.equals(user.getEmail(), email) || !Objects.equals(user.getDisplayName(), name)) {
             logger.debug("Updating user info for {}: email/name changed.", user.getUuid());
        }
        
        user.setEmail(email);
        user.setDisplayName(name);
        userRepository.save(user);

        logger.info("OAuth User Loaded: {} ({}) [{}]", user.getEmail(), user.getUuid(), user.getRole());

        Map<String, Object> merged = new HashMap<>(attrs);
        merged.put("app_user_id", user.getUuid()); // internal stable UUID

        return new DefaultOAuth2User(
                List.of(new SimpleGrantedAuthority("ROLE_" + user.getRole().name())),
                merged,
                "app_user_id"
        );
    }

    private String getAttr(Map<String, Object> attrs, String key) {
        return getAttr(attrs, key, null);
    }

    private String getAttr(Map<String, Object> attrs, String key, String fallback) {
        Object v = attrs.get(key);
        if (v == null) return fallback;
        return v.toString();
    }
}

