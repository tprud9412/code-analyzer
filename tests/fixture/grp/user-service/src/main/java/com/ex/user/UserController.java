package com.ex.user;

@RestController
@RequestMapping("/users")
public class UserController {
    @Autowired
    private UserService userService;
    @Autowired
    private RestTemplate restTemplate;
    @Value("${report.url}")
    private String reportUrl;

    @GetMapping("/{id}")
    public User get(@PathVariable String id) {
        return userService.find(id);
    }

    @PostMapping("/report")
    public String report(@RequestParam String name) {
        String url = reportUrl + "/internal/report?name=" + name;
        return restTemplate.getForObject(url, String.class);
    }

    @GetMapping("/health")
    public String health() {
        return userService.raw("select 1");
    }
}
