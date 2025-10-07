package cohort_65.java.forumservice.security;

import cohort_65.java.forumservice.post.service.PostService;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Component;

@Component("webSecurity")
public class CustomWebSecurity {

    private final PostService postService;

    public CustomWebSecurity(PostService postService) {
        this.postService = postService;
    }

    public boolean isCurrentUser(Authentication authentication, String login) {
        return authentication != null && authentication.getName().equals(login);
    }

    public boolean isPostAuthor(Authentication authentication, String postId) {
        if (authentication == null) return false;
        var post = postService.getPostById(postId);
        return post != null && authentication.getName().equals(post.getAuthor());
    }
}
