package com.ex.member;

public interface MemberRepository extends JpaRepository<Member, Long> {
    List<Order> findOrdersByMemberId(Long memberId);
}
