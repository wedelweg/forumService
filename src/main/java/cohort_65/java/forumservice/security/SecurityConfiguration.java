package cohort_65.java.forumservice.security;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.expression.WebExpressionAuthorizationManager;

@Configuration
@EnableWebSecurity
public class SecurityConfiguration {

    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        http.httpBasic(Customizer.withDefaults());
        http.csrf(csrf -> csrf.disable());
        http.authorizeHttpRequests(authorize -> authorize

                .requestMatchers("/account/register").permitAll()
                .requestMatchers(HttpMethod.POST, "/login").authenticated()
                .requestMatchers(HttpMethod.DELETE, "/account/user/{login}")
                .access(new WebExpressionAuthorizationManager(
                        "hasRole('ADMIN') or authentication.name == #login"))
                .requestMatchers(HttpMethod.PUT, "/account/user/{login}")
                .access(new WebExpressionAuthorizationManager(
                        "authentication.name == #login"))
                .requestMatchers(HttpMethod.PUT, "/account/user/{login}/role/{role}")
                .hasRole("ADMIN")
                .requestMatchers(HttpMethod.DELETE, "/account/user/{login}/role/{role}")
                .hasRole("ADMIN")
                .requestMatchers(HttpMethod.PUT, "/account/password")
                .access(new WebExpressionAuthorizationManager(
                        "authentication.name == #login"))
                .requestMatchers(HttpMethod.GET, "/account/user/{login}").authenticated()

                .requestMatchers(HttpMethod.POST, "/post/{author}")
                .access(new WebExpressionAuthorizationManager(
                        "authentication.name == #author"))
                .requestMatchers(HttpMethod.GET, "/post/{id}")
                .authenticated()
                .requestMatchers(HttpMethod.DELETE, "/post/{id}")
                .access(new WebExpressionAuthorizationManager(
                        "authentication.name == #author or hasRole('MODERATOR')"))
                .requestMatchers(HttpMethod.PUT, "/post/{id}")
                .access(new WebExpressionAuthorizationManager(
                        "authentication.name == #author"))
                .requestMatchers(HttpMethod.PUT, "/post/{id}/like")
                .authenticated()
                .requestMatchers(HttpMethod.PUT, "/post/{id}/comment/{author}")
                .access(new WebExpressionAuthorizationManager(
                        "authentication.name == #author"))
                .requestMatchers(HttpMethod.POST, "/posts/**").permitAll()
                .requestMatchers(HttpMethod.GET, "/posts/**").permitAll()

                .anyRequest().authenticated()
        );
        return http.build();
    }
}
