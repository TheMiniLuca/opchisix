package io.github.theminiluca.opchisix;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;

@Controller
public class LoginController {

    private static final Logger logger = LoggerFactory.getLogger(LoginController.class);

    @GetMapping("/login")
    public String loginPage(org.springframework.ui.Model model) {
        logger.debug("Accessing login page via LoginController");
        return "login"; // returns templates/login.html
    }
}
