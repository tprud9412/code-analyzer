package com.ex.member;

@RestController
@RequestMapping("/admin/members")
public class AdminMemberController {
    @Autowired
    private MemberService memberService;

    @DeleteMapping("/{id}")
    public void forceDelete(@PathVariable Long id) {
        memberService.remove(id);
    }
}
