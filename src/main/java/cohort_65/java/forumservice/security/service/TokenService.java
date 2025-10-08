package cohort_65.java.forumservice.security.service;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import javax.crypto.SecretKey;
import java.util.Date;

@Service
public class TokenService {

    private final SecretKey accessKey;
    private final SecretKey refreshKey;

    public TokenService(@Value("${key.access}") String accessPhrase,
                        @Value("${key.refresh}") String refreshPhrase) {
        this.accessKey = Keys.hmacShaKeyFor(Decoders.BASE64.decode(accessPhrase));
        this.refreshKey = Keys.hmacShaKeyFor(Decoders.BASE64.decode(refreshPhrase));
    }

    // ------------------- GENERATION -------------------
    public String generateAccessToken(String username) {
        Date now = new Date();
        Date expirationDate = new Date(now.getTime() + 1000 * 60 * 60); // 1 час

        return Jwts.builder()
                .subject(username)
                .expiration(expirationDate)
                .signWith(accessKey)
                .compact();
    }

    public String generateRefreshToken(String username) {
        Date now = new Date();
        Date expirationDate = new Date(now.getTime() + 1000 * 60 * 60 * 24 * 7); // 7 дней

        return Jwts.builder()
                .subject(username)
                .expiration(expirationDate)
                .signWith(refreshKey)
                .compact();
    }

    // ------------------- VALIDATION -------------------
    public boolean validateAccessToken(String accessToken) {
        return validateToken(accessToken, accessKey);
    }

    public boolean validateRefreshToken(String refreshToken) {
        return validateToken(refreshToken, refreshKey);
    }

    private boolean validateToken(String token, SecretKey key) {
        try {
            Jwts.parser()
                    .verifyWith(key)
                    .build()
                    .parseSignedClaims(token);
            return true;
        } catch (JwtException e) {
            return false;
        }
    }

    // ------------------- CLAIMS -------------------
    public Claims getAccessTokenClaims(String token) {
        return getClaims(token, accessKey);
    }

    public Claims getRefreshTokenClaims(String token) {
        return getClaims(token, refreshKey);
    }

    private Claims getClaims(String token, SecretKey key) {
        return Jwts.parser()
                .verifyWith(key)
                .build()
                .parseSignedClaims(token)
                .getPayload();
    }

    // ------------------- TOKEN FROM REQUEST -------------------
    public String getTokenFromRequest(HttpServletRequest request, String tokenParamName) {
        Cookie[] cookies = request.getCookies();
        if (cookies != null) {
            for (Cookie cookie : cookies) {
                if (cookie.getName().equals(tokenParamName)) {
                    return cookie.getValue();
                }
            }
        }
        return null;
    }
}
