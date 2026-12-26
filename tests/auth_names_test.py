"""이름만 보고 로그인·권한 확인이라고 볼 것과 아닌 것.

본문이 저장소에 있으면 본문으로 판정한다(anon.py). 여기서 보는 것은 라이브러리라서 이름밖에 없을 때다.
틀리면 양쪽 다 나쁘다: 아닌 것을 문으로 보면 인증 없는 주소를 놓치고, 문을 못 알아보면 헛된 후보가 는다."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from analyzer.code import sinks as S  # noqa: E402

GATE = """isAuthenticated requireAuth ensureLoggedIn() passport.authenticate('jwt') auth authMiddleware checkToken jwt({secret}) expressJwt({}) verifyToken adminOnly isAdmin requireRole('admin') guard loginGuard
protect protectRoute keycloak.protect() basicAuth({}) checkPermissions loginRequired mylogin_required checkloginfilter requireloginmiddleware checkLogInStatus SSOFilter useSSO gssoInterceptor OAuthFilter
checkJWTtoken tokenValidator memberOnly asyncHandler(requireLogin) [auth,upload] wrap(auth.required) [ThrottlerGuard,JwtAuthGuard] LoginCheckInterceptor JwtAuthenticationFilter this.logService.requireLogin
auth.required authenticate_user! require_login validateUserToken authHandler.isAuthenticated permission_required AuthInterceptor SessionInterceptor login_required apiKeyAuth api_key_auth roles
get_current_user validateApiKey authenticateRequest sessionGuard login_required(login_url='/in') LoginInterceptor AdminFilter,TokenFilter checkAccessToken isAuthorized() security.isAuthorized()
ensureAuthorized authorizeRequest RequiresAuthorization authorise is_authorized AuthorizationFilter AuthorizeAttribute authRoutes.requireLogin authRouter.authenticate requireBearerAuth({verifier})""".split()
OTHER = ["cors({ origin: true, credentials: true })", "CrossOrigin", "processOrder", "blogIndex", "catalogInput", "LogInterceptor", "LogInfo", "bloginfo", "designInput", "signInfo", "BaseLesson",
         "requestProcessor", "compressor", "tabActive", "insecure", "associated", "csrf.Protect(key)", "validate(loginSchema)", "validate(authValidation.register)", "upload.single('passport')",
         "limiter('login')", "limiters.login", "verify_authenticity_token", "require_no_authentication", "isNotLoggedIn", "isNotAuthenticated", "checkNotAuthenticated", "redirectIfLoggedIn",
         "AuthenticateSession", "auth.session", "passport.deserializeUser", "protect_from_forgery", "accessControlAllowOrigin", "helmet.frameguard()", "helmet()", "passport.initialize()",
         "passport.session()", "permissionsPolicy()", "crossOriginResourcePolicy", "unprotected", "allowUnauthenticated", "isUnauthenticated", "catalogOnly", "loginSchema", "loginForm", "authorOnly",
         "createProxyMiddleware({ target: process.env.AUTH_SERVICE_URL })", "proxy('http://auth-service')", "middleware.CORS()", "DjangoFilterBackend", "invalidateSession", "targetUser", "LoginLimiter", "unauthorized", "Unauthorized", "authorById", "loadAuthor", "authorship",
         "mcpAuthRouter({ provider, issuerUrl })", "mcpAuthMetadataRouter(options)", "authRoutes", "auth.routes", "loginRouter"]


def main() -> int:
    bad = [f"문인데 아니라고 함: {x}" for x in GATE if not S.auth_like(x)] + [f"문이 아닌데 문이라고 함: {x}" for x in OTHER if S.auth_like(x)]
    print(f"이름으로 본 로그인 확인: {len(GATE) + len(OTHER)}개 가운데 틀린 것 {len(bad)}")
    for b in bad:
        print("  ✘", b)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
