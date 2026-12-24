# Kubernetes Ingress · Service
> 확장자: .yml, .yaml, .tpl, .json
> 신호: kind: Ingress, kind: Service, kind: IngressRoute, kind: HTTPRoute, nginx.ingress.kubernetes.io, kind: NetworkPolicy
> 층: 1
> 문: kind: Ingress, kind: IngressRoute, kind: HTTPRoute, type: LoadBalancer, type: NodePort, kind: NetworkPolicy, hostPort, hostNetwork: true
> 순서: LoadBalancer → Ingress 하나(호스트와 가장 긴 주소) → Service → 파드 안의 앱

## kubernetes.ingress-annotation — 인증 설정은 그 Ingress 하나에만 걸린다
> 신호: nginx.ingress.kubernetes.io/auth, auth-url, auth-type, whitelist-source-range, traefik.ingress.kubernetes.io/router.middlewares
- **확인**: 이 서비스로 가는 Ingress 를 **전부** 찾아 하나씩 본다. 인증 주석(`auth-url`, `auth-type`, `whitelist-source-range`)이 이 주소를 처리하는 Ingress 에 있는지 본다. 주소가 더 긴 Ingress 가 이긴다.
- **뚫림**: 다른 Ingress 가 같은 서비스를 인증 주석 없이 내보낸다(다른 호스트이거나 더 긴 주소).
- **막힘**: 이 서비스로 가는 모든 Ingress 에 인증 주석이 있거나, 앱이 스스로 확인한다.

## kubernetes.service-type — 앞단을 거치지 않고 파드에 닿는 길
> 신호: type: LoadBalancer, type: NodePort, hostPort, hostNetwork, externalIPs
- **확인**: 이 앱의 Service 가 `LoadBalancer`·`NodePort` 인지, 파드에 `hostPort`·`hostNetwork: true` 가 있는지 본다.
- **뚫림**: 막는 일을 Ingress 나 게이트웨이가 하는데 앱이 이 길로 직접 불린다. 헤더로 사용자를 정하는 앱이면 아무나 될 수 있다.
- **막힘**: `ClusterIP`(적지 않으면 기본값)라 밖에서 직접 닿지 않는다.

## kubernetes.rewrite — 고친 주소가 앱에 간다
> 신호: rewrite-target, use-regex, stripPrefix, URLRewrite
- **확인**: `rewrite-target: /$2` 가 있으면 앱이 받는 주소를 계산해 이 주소에 닿는 Ingress 규칙을 모두 찾는다.
- **뚫림**: 공개로 연 앞부분(`/public(/|$)(.*)`)을 떼면 관리 주소가 된다.
- **막힘**: 떼어 낸 뒤에도 공개 주소에만 닿는다.

## kubernetes.snippet — 끼워 넣은 nginx 설정
> 신호: configuration-snippet, server-snippet, auth-snippet
- **확인**: 스니펫에 `auth_request off`, `allow all`, `proxy_set_header` 가 있는지 본다.
- **뚫림**: 스니펫이 인증을 끄거나, 손님이 보낸 신원 헤더를 그대로 넘긴다.
- **막힘**: 스니펫이 신원 헤더를 지우거나 덮어쓴다.

## kubernetes.inside — 클러스터 안에서는 누구나 부를 수 있나
> 신호: kind: NetworkPolicy, ClusterIP, /internal
- **확인**: 이 기능이 "내부에서만 부른다" 는 이유로 확인이 없으면, 밖에서 그 주소로 가는 길(Ingress 의 `/`, 게이트웨이의 `/**`)이 있는지 먼저 본다.
- **뚫림**: 넓은 길(`path: /`)이 `/internal` 까지 넘겨준다.
- **막힘**: 밖으로 난 길에 이 주소가 들어가지 않는다. (안쪽 파드가 부를 수 있는 것은 따로 적는다.)
