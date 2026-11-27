package com.ex.member;

@Service
public class MemberService {
    @Autowired
    private MemberRepository memberRepository;

    public Member update(Long id, MemberUpdateRequest req) {
        Member m = memberRepository.findById(id).get();
        BeanUtils.copyProperties(req, m);
        return memberRepository.save(m);
    }

    public Member updateProfile(Long id, ProfileRequest req) {
        Member m = memberRepository.findById(id).get();
        m.setNickname(req.getNickname());
        return memberRepository.save(m);
    }

    public List<Order> orders(Long memberId) {
        return memberRepository.findOrdersByMemberId(memberId);
    }

    public void changeGrade(Long id, String grade) {
        Member m = memberRepository.findById(id).get();
        m.setRole(grade);
        memberRepository.save(m);
    }

    public void remove(Long id) {
        memberRepository.deleteById(id);
    }
}
