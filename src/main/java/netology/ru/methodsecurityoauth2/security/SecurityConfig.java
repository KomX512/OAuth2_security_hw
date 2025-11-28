package netology.ru.methodsecurityoauth2.security;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.factory.PasswordEncoderFactories;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.security.web.SecurityFilterChain;

import static org.springframework.security.config.Customizer.withDefaults;

@Configuration
@EnableWebSecurity
@EnableMethodSecurity(securedEnabled = true, jsr250Enabled = true)
public class SecurityConfig {

    private final PasswordEncoder encoder = PasswordEncoderFactories.createDelegatingPasswordEncoder();
    private final User.UserBuilder userBuilder = User.builder().passwordEncoder(encoder::encode);

    @Bean
    UserDetailsService userAuthentication() {
        UserDetails admin = userBuilder.username("admin").password("admin123").roles("READ", "WRITE", "DELETE").build();
        UserDetails reader = userBuilder.username("reader").password("reader123").roles("READ").build();
        UserDetails writer = userBuilder.username("writer").password("writer123").roles("WRITE").build();
        UserDetails delete = userBuilder.username("delete").password("killer123").roles("DELETE").build();
        UserDetails readwrite = userBuilder.username("readwrite").password("123123123").roles("READ", "WRITE").build();
        UserDetails guest = userBuilder.username("guest").password("guest123").authorities("READ").build();
        return new InMemoryUserDetailsManager(admin, reader, writer, delete, readwrite, guest);
    }

    @Bean
    public SecurityFilterChain filters(HttpSecurity http) throws Exception {
        http
                .authorizeHttpRequests((authz) -> authz
                        .requestMatchers("/").permitAll()
                        .anyRequest().authenticated()
                )
                .httpBasic(withDefaults())
                .formLogin(withDefaults());

        return http.build();
    }
}
