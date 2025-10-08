package cohort_65.java.forumservice.security.controller;

import cohort_65.java.forumservice.security.dto.LoginRequestDto;
import cohort_65.java.forumservice.security.dto.TokenResponseDto;
import cohort_65.java.forumservice.security.service.AuthService;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/auth")
@RequiredArgsConstructor
public class AuthController {

    private final AuthService authService;

    // ------------------- LOGIN -------------------
    @PostMapping("/login")
    public void login(@RequestBody LoginRequestDto loginRequestDto, HttpServletResponse response) {
        TokenResponseDto tokenResponseDto = authService.login(loginRequestDto);

        Cookie access = new Cookie("Access-Token", tokenResponseDto.getAccessToken());
        access.setHttpOnly(true);
        access.setPath("/");
        access.setMaxAge(60 * 60); // 1 час
        response.addCookie(access);

        Cookie refresh = new Cookie("Refresh-Token", tokenResponseDto.getRefreshToken());
        refresh.setHttpOnly(true);
        refresh.setPath("/");
        refresh.setMaxAge(7 * 24 * 60 * 60); // 7 дней
        response.addCookie(refresh);
    }

    // ------------------- LOGOUT -------------------
    @GetMapping("/logout")
    public void logout(HttpServletResponse response) {
        Cookie access = new Cookie("Access-Token", null);
        access.setHttpOnly(true);
        access.setPath("/");
        access.setMaxAge(0);
        response.addCookie(access);

        Cookie refresh = new Cookie("Refresh-Token", null);
        refresh.setHttpOnly(true);
        refresh.setPath("/");
        refresh.setMaxAge(0);
        response.addCookie(refresh);
    }

    // ------------------- NEW ACCESS TOKEN -------------------
    @GetMapping("/access")
    public void getNewAccess(HttpServletRequest request, HttpServletResponse response) {
        TokenResponseDto tokenResponseDto = authService.getNewTokens(request);

        Cookie newAccess = new Cookie("Access-Token", tokenResponseDto.getAccessToken());
        newAccess.setHttpOnly(true);
        newAccess.setPath("/");
        newAccess.setMaxAge(60 * 60);
        response.addCookie(newAccess);
    }
}
