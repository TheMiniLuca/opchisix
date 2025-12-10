package io.github.theminiluca.opchisix.security;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.ApplicationListener;
import org.springframework.security.authentication.event.AbstractAuthenticationEvent;
import org.springframework.security.authentication.event.AbstractAuthenticationFailureEvent;
import org.springframework.security.authentication.event.AuthenticationSuccessEvent;
import org.springframework.stereotype.Component;

@Component
public class LoginEventListener implements ApplicationListener<AbstractAuthenticationEvent> {

    private static final Logger logger = LoggerFactory.getLogger(LoginEventListener.class);

    @Override
    public void onApplicationEvent(AbstractAuthenticationEvent event) {
        if (event instanceof AuthenticationSuccessEvent successEvent) {
             String username = successEvent.getAuthentication().getName();
             logger.info("LOGIN SUCCESS: User '{}' logged in successfully.", username);
        } else if (event instanceof AbstractAuthenticationFailureEvent failureEvent) {
             String username = failureEvent.getAuthentication().getName();
             String error = failureEvent.getException().getMessage();
             logger.warn("LOGIN FAILED: User '{}' failed to login. Reason: {}", username, error);
        }
    }
}
