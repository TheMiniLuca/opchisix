package io.github.theminiluca.opchisix;

import io.github.theminiluca.opchisix.domain.Role;
import io.github.theminiluca.opchisix.domain.User;
import io.github.theminiluca.opchisix.domain.UserRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Controller;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;

import java.util.UUID;

@Controller
public class SignupController {

    private static final Logger logger = LoggerFactory.getLogger(SignupController.class);
    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;

    public SignupController(UserRepository userRepository, PasswordEncoder passwordEncoder) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
    }

    @GetMapping("/signup")
    public String signupPage() {
        logger.debug("Accessing signup page");
        return "signup";
    }

    @PostMapping("/signup")
    @Transactional
    public String register(@RequestParam("email") String email,
                           @RequestParam("password") String password,
                           @RequestParam("confirmPassword") String confirmPassword,
                           @RequestParam("nickname") String nickname,
                           Model model) {
        
        boolean hasError = false;

        // Password Strength Check
        if (!password.matches("^(?=.*[a-zA-Z])(?=.*[0-9]).{8,}$")) {
            logger.warn("Signup failed: Weak password for email {}", email);
            model.addAttribute("passwordError", "비밀번호는 8자 이상이어야 하며, 영문자와 숫자를 포함해야 합니다.");
            hasError = true;
        }

        // Password Match Check
        if (!password.equals(confirmPassword)) {
            logger.warn("Signup failed: Passwords do not match for email {}", email);
            model.addAttribute("matchError", "비밀번호가 일치하지 않습니다.");
            hasError = true;
        }

        // Email Duplicate Check
        if(userRepository.findByEmail(email).isPresent()) {
            logger.warn("Signup failed: Email already exists - {}", email);
            model.addAttribute("emailError", "이미 사용 중인 이메일입니다.");
            hasError = true;
        }

        if (hasError) {
            // Add input values back to model so user doesn't have to retype everything
            model.addAttribute("nickname", nickname);
            model.addAttribute("email", email);
            return "signup";
        }

        User user = new User();
        user.setEmail(email);
        user.setPassword(passwordEncoder.encode(password));
        user.setNickname(nickname);
        user.setDisplayName(nickname);
        user.setUuid(UUID.randomUUID().toString());
        user.setProvider("local");
        user.setProviderId(email);
        user.setRole(Role.USER);
        user.setEnabled(false);

        String code = UUID.randomUUID().toString().substring(0, 8);
        user.setVerificationCode(code);

        userRepository.save(user);

        logger.info("New user registered: {} (Enabled: false). Verification code: {}", email, code);
        
        // [Email Service Stub]
        System.out.println("# [EMAIL-VERIFY] To: " + email + ", Link: http://localhost:8080/verify?code=" + code);

        model.addAttribute("message", "Registration successful! Check your email (Console) to verify.");
        return "login"; // Redirect explicitly or show login with message
    }

    @GetMapping("/verify")
    @Transactional
    public String verify(@RequestParam("code") String code, org.springframework.web.servlet.mvc.support.RedirectAttributes redirectAttributes) {
        return userRepository.findByVerificationCode(code)
                .map(user -> {
                    user.setEnabled(true);
                    user.setVerificationCode(null);
                    userRepository.save(user);
                    logger.info("User verified: {}", user.getEmail());
                    redirectAttributes.addFlashAttribute("message", user.getEmail() + " 계정이 정상적으로 생성되었습니다. 다시 로그인해주세요.");
                    return "redirect:/login";
                })
                .orElseGet(() -> {
                    logger.warn("Invalid verification attempt with code: {}", code);
                    redirectAttributes.addFlashAttribute("error", "인증 코드가 유효하지 않거나 만료되었습니다.");
                    return "redirect:/login";
                });
    }
}
