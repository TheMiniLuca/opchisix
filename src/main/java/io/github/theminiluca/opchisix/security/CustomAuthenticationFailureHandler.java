package io.github.theminiluca.opchisix.security;

import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.DisabledException;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.authentication.SimpleUrlAuthenticationFailureHandler;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;

@Component
public class CustomAuthenticationFailureHandler extends SimpleUrlAuthenticationFailureHandler {

    private static final org.slf4j.Logger logger = org.slf4j.LoggerFactory.getLogger(CustomAuthenticationFailureHandler.class);

    @Override
    public void onAuthenticationFailure(HttpServletRequest request, HttpServletResponse response, AuthenticationException exception) throws IOException, ServletException {
        logger.error("Login Failed. Exception Type: {}, Message: {}", exception.getClass().getName(), exception.getMessage());
        
        String errorParam = "error";

        if (exception instanceof DisabledException) {
            errorParam = "disabled";
        } else if (exception instanceof BadCredentialsException) {
            errorParam = "bad_credentials";
        }

        // Default to /login?error or /login?error=disabled
        setDefaultFailureUrl("/login?error=" + errorParam);
        super.onAuthenticationFailure(request, response, exception);
    }
}
