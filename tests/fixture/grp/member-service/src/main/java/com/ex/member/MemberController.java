package com.ex.member;

@RestController
@RequestMapping("/members")
public class MemberController {
    @Autowired
    private MemberService memberService;
    @Autowired
    private MemberRepository memberRepository;

    @PutMapping("/me")
    public Member updateMe(@RequestBody MemberUpdateRequest req, @AuthenticationPrincipal User user) {
        return memberService.update(user.getId(), req);
    }

    @PutMapping("/me/profile")
    public Member updateProfile(@RequestBody ProfileRequest req, @AuthenticationPrincipal User user) {
        return memberService.updateProfile(user.getId(), req);
    }

    @GetMapping("/{id}/orders")
    public List<Order> orders(@PathVariable Long id) {
        return memberService.orders(id);
    }

    @GetMapping("/me/orders")
    public List<Order> myOrders(@AuthenticationPrincipal User user) {
        return memberService.orders(user.getId());
    }

    @GetMapping("/{id}/detail")
    public Member detail(@PathVariable Long id, @AuthenticationPrincipal User user) {
        Member m = memberRepository.findById(id).get();
        if (!m.getOwnerId().equals(user.getId())) {
            throw new AccessDeniedException("not owner");
        }
        return m;
    }

    @PreAuthorize("hasRole('ADMIN')")
    @DeleteMapping("/{id}")
    public void delete(@PathVariable Long id) {
        memberService.remove(id);
    }

    @PutMapping("/{id}/grade")
    public void grade(@PathVariable Long id, @RequestParam String grade) {
        memberService.changeGrade(id, grade);
    }
}
