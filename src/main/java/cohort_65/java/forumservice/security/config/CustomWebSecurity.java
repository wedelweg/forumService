package cohort_65.java.forumservice.security.config;

import cohort_65.java.forumservice.post.dto.PostDto;
import cohort_65.java.forumservice.post.service.PostService;
import org.springframework.stereotype.Component;

@Component("webSecurity")
public class CustomWebSecurity {

    private final PostService postService;

    public CustomWebSecurity(PostService postService) {
        this.postService = postService;
    }

    /**
     * Проверка: текущий пользователь совпадает с логином в URL
     */
    public boolean isCurrentUser(String username, String login) {
        return username != null && username.equals(login);
    }

    /**
     * Проверка: является ли пользователь автором поста
     */
    public boolean isPostAuthor(String username, String postId) {
        PostDto post = postService.getPostById(postId); // возвращается DTO
        return post != null && username.equals(post.getAuthor());
    }

    /**
     * Проверка: является ли пользователь автором комментария
     */
    public boolean isCommentAuthor(String username, String commentAuthor) {
        return username != null && username.equals(commentAuthor);
    }
}
