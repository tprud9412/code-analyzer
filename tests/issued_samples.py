"""issued_test 의 표본. 줄 끝 표시 `//= 갈래` · `#= 갈래`: 그 줄에서 "토큰이 우리 앱에 준 것인지 보지 않는다" 가 나와야 한다
  swap 앱이 보낸 소셜 토큰으로 로그인 · link 로그인한 사람의 계정에 연결 · free 받는 쪽을 보지 않는 서명 확인 · field 어느 서비스용인지 적는 칸을 보지 않는다
표시가 없는 줄에서 나오면 틀린 것이다. 표본은 이 시험을 위해 지어낸 것이다"""

SRC = {
    # 스프링: 앱이 보낸 토큰 / 서버가 코드로 받아 온 토큰
    "spring": {
        "pom.xml": "<project><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>",
        "src/main/java/a/AuthController.java": """package a;
import org.springframework.web.bind.annotation.*;
@RestController
@RequestMapping("/api/auth")
public class AuthController {
    private final AuthService authService;
    public AuthController(AuthService authService) { this.authService = authService; }
    @PostMapping("/kakao")
    public TokenResponse kakao(@RequestBody SocialLoginRequest request) {
        return authService.kakaoLogin(request.getAccessToken());
    }
    @PostMapping("/naver")
    public TokenResponse naver(@RequestHeader("X-Social-Token") String socialToken) {
        return authService.naverLogin(socialToken);
    }
    @GetMapping("/google/callback")
    public TokenResponse google(@RequestParam String code) {
        return authService.googleLogin(code);
    }
}
""",
        "src/main/java/a/SocialLoginRequest.java": "package a;\npublic class SocialLoginRequest {\n    private String accessToken;\n    public String getAccessToken() { return accessToken; }\n}\n",
        "src/main/java/a/AuthService.java": """package a;
import org.springframework.stereotype.Service;
@Service
public class AuthService {
    private final KakaoClient kakaoClient;
    private final NaverClient naverClient;
    private final GoogleClient googleClient;
    private final UserRepository users;
    private final JwtProvider jwt;
    public AuthService(KakaoClient k, NaverClient n, GoogleClient g, UserRepository users, JwtProvider jwt) {
        this.kakaoClient = k; this.naverClient = n; this.googleClient = g; this.users = users; this.jwt = jwt;
    }
    public TokenResponse kakaoLogin(String accessToken) {
        KakaoProfile p = kakaoClient.getUserInfo(accessToken);
        User user = users.findByKakaoId(p.getId()).orElseGet(() -> users.save(new User(p)));
        return new TokenResponse(jwt.createToken(user.getId()));
    }
    public TokenResponse naverLogin(String token) {
        NaverProfile p = naverClient.profile(token);
        User user = users.findByNaverId(p.getId()).orElseGet(() -> users.save(new User(p)));
        return new TokenResponse(jwt.createToken(user.getId()));
    }
    public TokenResponse googleLogin(String code) {
        String accessToken = googleClient.exchange(code);
        GoogleProfile p = googleClient.profile(accessToken);
        User user = users.findByGoogleId(p.getSub()).orElseGet(() -> users.save(new User(p)));
        return new TokenResponse(jwt.createToken(user.getId()));
    }
}
""",
        "src/main/java/a/KakaoClient.java": """package a;
import org.springframework.http.*;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestTemplate;
@Component
public class KakaoClient {
    private final RestTemplate rest = new RestTemplate();
    public KakaoProfile getUserInfo(String accessToken) {
        HttpHeaders headers = new HttpHeaders();
        headers.add("Authorization", "Bearer " + accessToken);
        HttpEntity<Void> entity = new HttpEntity<>(headers);
        return rest.exchange("https://kapi.kakao.com/v2/user/me", HttpMethod.GET, entity, KakaoProfile.class).getBody(); //= swap
    }
}
""",
        "src/main/java/a/NaverClient.java": """package a;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.web.reactive.function.client.WebClient;
@Component
public class NaverClient {
    @Value("${naver.user-info-uri}")
    private String userInfoUri;
    private final WebClient web = WebClient.create();
    public NaverProfile profile(String token) {
        return web.get()
            .uri(userInfoUri) //= swap
            .headers(h -> h.setBearerAuth(token))
            .retrieve().bodyToMono(NaverProfile.class).block();
    }
}
""",
        "src/main/java/a/GoogleClient.java": """package a;
import org.springframework.http.*;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestTemplate;
@Component
public class GoogleClient {
    private final RestTemplate rest = new RestTemplate();
    public String exchange(String code) {
        return rest.postForObject("https://oauth2.googleapis.com/token", body(code), TokenAnswer.class).getAccessToken();
    }
    public GoogleProfile profile(String accessToken) {
        HttpHeaders headers = new HttpHeaders();
        headers.setBearerAuth(accessToken);
        return rest.exchange("https://www.googleapis.com/oauth2/v3/userinfo", HttpMethod.GET, new HttpEntity<>(headers), GoogleProfile.class).getBody();
    }
    private Object body(String code) { return java.util.Map.of("code", code, "grant_type", "authorization_code"); }
}
""",
        "src/main/resources/application.yml": "naver:\n  user-info-uri: https://openapi.naver.com/v1/nid/me\n",
    },
    # 주소를 인터페이스에 적어 둔 것 · 애플의 공개키로 서명만 본다
    "feign": {
        "pom.xml": "<project><dependencies><dependency><groupId>org.springframework.cloud</groupId><artifactId>spring-cloud-starter-openfeign</artifactId></dependency></dependencies></project>",
        "src/main/java/c/KakaoInfoClient.java": """package c;
import org.springframework.cloud.openfeign.FeignClient;
import org.springframework.web.bind.annotation.*;
@FeignClient(name = "kakaoInfoClient", url = "${kakao.info-url}")
public interface KakaoInfoClient {
    @GetMapping("/v2/user/me")
    KakaoUser getInfo(@RequestHeader("Authorization") String token);
}
""",
        "src/main/resources/application.properties": "kakao.info-url=https://kapi.kakao.com\n",
        "src/main/java/c/OauthController.java": """package c;
import org.springframework.web.bind.annotation.*;
@RestController
@RequestMapping("/oauth")
public class OauthController {
    private final OauthService service;
    public OauthController(OauthService service) { this.service = service; }
    @PostMapping("/kakao")
    public String kakao(@RequestBody OauthRequest req) { return service.kakao(req.getToken()); }
    @PostMapping("/apple")
    public String apple(@RequestBody OauthRequest req) { return service.apple(req.getToken()); }
    @PostMapping("/apple2")
    public String apple2(@RequestBody OauthRequest req) { return service.apple2(req.getToken()); }
}
""",
        "src/main/java/c/OauthRequest.java": "package c;\npublic class OauthRequest {\n    private String token;\n    public String getToken() { return token; }\n}\n",
        "src/main/java/c/OauthService.java": """package c;
import io.jsonwebtoken.*;
import java.security.PublicKey;
import org.springframework.stereotype.Service;
@Service
public class OauthService {
    private final KakaoInfoClient kakaoInfoClient;
    private final ApplePublicKeys applePublicKeys;
    private final Members members;
    public OauthService(KakaoInfoClient k, ApplePublicKeys a, Members m) { this.kakaoInfoClient = k; this.applePublicKeys = a; this.members = m; }
    public String kakao(String token) {
        KakaoUser user = kakaoInfoClient.getInfo("Bearer " + token); //= swap
        return members.loginToken(user.getId());
    }
    public String apple(String token) {
        PublicKey key = applePublicKeys.find(token);
        Claims claims = Jwts.parserBuilder().setSigningKey(key).build().parseClaimsJws(token).getBody(); //= free
        return members.loginToken(claims.getSubject());
    }
    public String apple2(String token) {
        PublicKey key = applePublicKeys.find(token);
        Claims claims = Jwts.parserBuilder().setSigningKey(key).requireAudience("com.example.shop").build().parseClaimsJws(token).getBody();
        return members.loginToken(claims.getSubject());
    }
}
""",
    },
    # 앱 번호를 견준다
    "spring_ok": {
        "pom.xml": "<project><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>",
        "src/main/java/b/LoginController.java": """package b;
import org.springframework.http.*;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.client.RestTemplate;
@RestController
public class LoginController {
    private final RestTemplate rest = new RestTemplate();
    private final long appId = 123456L;
    @PostMapping("/login/kakao")
    public String login(@RequestBody LoginForm form) {
        HttpHeaders headers = new HttpHeaders();
        headers.set("Authorization", "Bearer " + form.getAccessToken());
        HttpEntity<Void> entity = new HttpEntity<>(headers);
        TokenInfo info = rest.exchange("https://kapi.kakao.com/v1/user/access_token_info", HttpMethod.GET, entity, TokenInfo.class).getBody();
        if (info.getAppId() != appId) {
            throw new IllegalArgumentException("다른 앱의 토큰");
        }
        KakaoProfile p = rest.exchange("https://kapi.kakao.com/v2/user/me", HttpMethod.GET, entity, KakaoProfile.class).getBody();
        return JwtUtil.create(p.getId());
    }
}
""",
        "src/main/java/b/LoginForm.java": "package b;\npublic class LoginForm {\n    private String accessToken;\n    public String getAccessToken() { return accessToken; }\n}\n",
    },
    "node": {
        "package.json": '{"name":"n","dependencies":{"express":"4","axios":"1","jsonwebtoken":"9","google-auth-library":"9","jwks-rsa":"3"}}',
        "src/app.js": """const express = require('express');
const axios = require('axios');
const jwt = require('jsonwebtoken');
const jwksClient = require('jwks-rsa');
const { OAuth2Client } = require('google-auth-library');
const { User } = require('./models');
const google = new OAuth2Client();
const apple = jwksClient({ jwksUri: 'https://appleid.apple.com/auth/keys' });
const KAKAO_ME = 'https://kapi.kakao.com/v2/user/me';
const app = express();
app.use(express.json());
const issue = (user) => jwt.sign({ sub: user.id }, process.env.JWT_SECRET);

app.post('/auth/kakao', async (req, res) => {
  const { accessToken } = req.body;
  const { data } = await axios.get(KAKAO_ME, { headers: { Authorization: `Bearer ${accessToken}` } }); //= swap
  const user = await User.findOrCreate({ kakaoId: data.id });
  res.json({ token: issue(user) });
});

app.post('/auth/facebook', async (req, res) => {
  const { data } = await axios.get(`https://graph.facebook.com/me?fields=id,email&access_token=${req.body.token}`); //= swap
  const user = await User.findOrCreate({ facebookId: data.id });
  res.json({ token: issue(user) });
});

app.post('/auth/google', async (req, res) => {
  const ticket = await google.verifyIdToken({ idToken: req.body.credential }); //= free
  const user = await User.findOrCreate({ googleId: ticket.getPayload().sub });
  res.json({ token: issue(user) });
});

app.post('/auth/google2', async (req, res) => {
  const ticket = await google.verifyIdToken({ idToken: req.body.credential, audience: process.env.GOOGLE_CLIENT_ID });
  const user = await User.findOrCreate({ googleId: ticket.getPayload().sub });
  res.json({ token: issue(user) });
});

app.post('/auth/apple', async (req, res) => {
  const head = jwt.decode(req.body.identityToken, { complete: true }).header;
  const applePublicKey = (await apple.getSigningKey(head.kid)).getPublicKey();
  const claims = jwt.verify(req.body.identityToken, applePublicKey, { algorithms: ['RS256'] }); //= free
  const user = await User.findOrCreate({ appleId: claims.sub });
  res.json({ token: issue(user) });
});

app.post('/auth/apple2', async (req, res) => {
  const head = jwt.decode(req.body.identityToken, { complete: true }).header;
  const applePublicKey = (await apple.getSigningKey(head.kid)).getPublicKey();
  const claims = jwt.verify(req.body.identityToken, applePublicKey, { algorithms: ['RS256'], audience: 'com.example.app', issuer: 'https://appleid.apple.com' });
  const user = await User.findOrCreate({ appleId: claims.sub });
  res.json({ token: issue(user) });
});

app.get('/auth/kakao/callback', async (req, res) => {
  const answer = await axios.post('https://kauth.kakao.com/oauth/token', { grant_type: 'authorization_code', client_id: process.env.KAKAO_ID, code: req.query.code });
  const me = await axios.get(KAKAO_ME, { headers: { Authorization: `Bearer ${answer.data.access_token}` } });
  const user = await User.findOrCreate({ kakaoId: me.data.id });
  res.json({ token: issue(user) });
});

app.get('/me', async (req, res) => {
  const claims = jwt.verify(req.headers.authorization.split(' ')[1], process.env.JWT_SECRET);
  res.json(await User.findByPk(claims.sub));
});
app.listen(3000);
""",
        "src/models.js": "module.exports.User = { findOrCreate: async (x) => x, findByPk: async (id) => ({ id }) };\n",
    },
    "nest": {
        "package.json": '{"name":"q","dependencies":{"@nestjs/common":"10","@nestjs/core":"10","@nestjs/axios":"3","@nestjs/jwt":"10"}}',
        "src/auth.controller.ts": """import { Body, Controller, Get, Post, Query, Req, UseGuards } from '@nestjs/common';
import { AuthService } from './auth.service';
import { JwtAuthGuard } from './jwt.guard';
@Controller('auth')
export class AuthController {
  constructor(private readonly authService: AuthService) {}
  @Post('kakao')
  async kakao(@Body() dto: { accessToken: string }) {
    return this.authService.loginWithKakao(dto.accessToken);
  }
  @UseGuards(JwtAuthGuard)
  @Post('link/line')
  async link(@Req() req: any, @Body() dto: { accessToken: string }) {
    return this.authService.linkLine(req.user.id, dto.accessToken);
  }
  @Get('kakao/callback')
  async callback(@Query('code') code: string) {
    return this.authService.kakaoCallback(code);
  }
}
""",
        "src/jwt.guard.ts": """import { AuthGuard } from '@nestjs/passport';
export class JwtAuthGuard extends AuthGuard('jwt') {}
""",
        "src/auth.service.ts": """import { Injectable } from '@nestjs/common';
import { HttpService } from '@nestjs/axios';
import { JwtService } from '@nestjs/jwt';
@Injectable()
export class AuthService {
  constructor(private readonly http: HttpService, private readonly jwt: JwtService, private readonly users: UsersService) {}
  async loginWithKakao(accessToken: string) {
    const { data } = await this.http.axiosRef.get('https://kapi.kakao.com/v2/user/me', { //= swap
      headers: { Authorization: `Bearer ${accessToken}` },
    });
    const user = await this.users.findOrCreate(data.id);
    return { token: this.jwt.sign({ sub: user.id }) };
  }
  async linkLine(userId: number, accessToken: string) {
    const { data } = await this.http.axiosRef.get('https://api.line.me/v2/profile', { headers: { Authorization: 'Bearer ' + accessToken } }); //= link
    await this.users.update(userId, { lineId: data.userId });
  }
  async kakaoCallback(code: string) {
    const { data } = await this.http.axiosRef.post('https://kauth.kakao.com/oauth/token', { code, grant_type: 'authorization_code' });
    return this.fromKakao(data.access_token);
  }
  private async fromKakao(accessToken: string) {
    const { data } = await this.http.axiosRef.get('https://kapi.kakao.com/v2/user/me', { headers: { Authorization: `Bearer ${accessToken}` } });
    return this.users.findOrCreate(data.id);
  }
}
""",
    },
    "django": {
        "requirements.txt": "django==4.2\ndjangorestframework==3.14\nrequests==2.31\nPyJWT==2.8\n",
        "manage.py": "import django\n",
        "shop/urls.py": """from django.urls import path
from . import views
urlpatterns = [
    path("auth/naver", views.NaverLogin.as_view()),
    path("auth/google", views.google_login),
    path("auth/google-ok", views.google_ok),
    path("sso", views.sso),
    path("sso-ok", views.sso_ok),
]
""",
        "shop/views.py": """import jwt
import requests
from django.conf import settings
from django.http import JsonResponse
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import AllowAny
from rest_framework.views import APIView

from .models import User
from .tokens import issue


class NaverLogin(APIView):
    permission_classes = [AllowAny]

    def post(self, request):
        access_token = request.data.get("access_token")
        answer = requests.get("https://openapi.naver.com/v1/nid/me", headers={"Authorization": f"Bearer {access_token}"})  #= swap
        user, _ = User.objects.get_or_create(naver_id=answer.json()["response"]["id"])
        return JsonResponse({"token": issue(user)})


@api_view(["POST"])
@permission_classes([AllowAny])
def google_login(request):
    info = requests.get("https://oauth2.googleapis.com/tokeninfo", params={"id_token": request.data["id_token"]}).json()  #= swap
    user, _ = User.objects.get_or_create(google_id=info["sub"])
    return JsonResponse({"token": issue(user)})


@api_view(["POST"])
@permission_classes([AllowAny])
def google_ok(request):
    info = requests.get("https://oauth2.googleapis.com/tokeninfo", params={"id_token": request.data["id_token"]}).json()
    if info["aud"] != settings.GOOGLE_CLIENT_ID:
        return JsonResponse({"error": "wrong app"}, status=401)
    user, _ = User.objects.get_or_create(google_id=info["sub"])
    return JsonResponse({"token": issue(user)})


jwks = jwt.PyJWKClient(settings.SSO_JWKS)


@api_view(["POST"])
@permission_classes([AllowAny])
def sso(request):
    token = request.data["token"]
    key = jwks.get_signing_key_from_jwt(token).key
    claims = jwt.decode(token, key, algorithms=["RS256"], options={"verify_aud": False})  #= free
    user, _ = User.objects.get_or_create(email=claims["email"])
    return JsonResponse({"token": issue(user)})


@api_view(["POST"])
@permission_classes([AllowAny])
def sso_ok(request):
    token = request.data["token"]
    key = jwks.get_signing_key_from_jwt(token).key
    claims = jwt.decode(token, key, algorithms=["RS256"], options={"verify_aud": False})
    if settings.SSO_CLIENT_ID not in claims["aud"]:
        return JsonResponse({"error": "wrong app"}, status=401)
    user, _ = User.objects.get_or_create(email=claims["email"])
    return JsonResponse({"token": issue(user)})
""",
        "shop/tokens.py": """import jwt
from django.conf import settings


def issue(user):
    return jwt.encode({"sub": user.id}, settings.SECRET_KEY, algorithm="HS256")


def read(token):
    return jwt.decode(token, settings.SECRET_KEY, algorithms=["HS256"], options={"verify_aud": False})
""",
        "shop/models.py": "from django.db import models\n\n\nclass User(models.Model):\n    email = models.CharField(max_length=200)\n",
    },
    "laravel": {
        "composer.json": '{"require":{"laravel/framework":"^10","laravel/socialite":"^5"}}',
        "routes/api.php": """<?php
use App\\Http\\Controllers\\SocialController;
use Illuminate\\Support\\Facades\\Route;
Route::post('/social/kakao', [SocialController::class, 'kakao']);
Route::post('/social/facebook', [SocialController::class, 'facebook']);
Route::get('/social/google/callback', [SocialController::class, 'google']);
""",
        "app/Http/Controllers/SocialController.php": """<?php
namespace App\\Http\\Controllers;
use App\\Models\\User;
use Illuminate\\Http\\Request;
use Laravel\\Socialite\\Facades\\Socialite;
class SocialController extends Controller
{
    public function kakao(Request $request)
    {
        $kakao = Socialite::driver('kakao')->userFromToken($request->input('access_token')); //= swap
        $user = User::firstOrCreate(['kakao_id' => $kakao->getId()]);
        return ['token' => $user->createToken('app')->plainTextToken];
    }
    public function facebook(Request $request)
    {
        $fb = Socialite::driver('facebook')->userFromToken($request->input('access_token'));
        $user = User::firstOrCreate(['facebook_id' => $fb->getId()]);
        return ['token' => $user->createToken('app')->plainTextToken];
    }
    public function google()
    {
        $google = Socialite::driver('google')->stateless()->user();
        $user = User::firstOrCreate(['google_id' => $google->getId()]);
        return ['token' => $user->createToken('app')->plainTextToken];
    }
}
""",
    },
    # 주소의 조각을 인자로 넘기는지 알 수 없는 틀: 요청에서 온다는 것이 짐작이라 한 단계 낮춘다
    "pixie": {
        "composer.json": '{"require": {"phpixie/framework": "2.*"}}',
        "classes/App/Controller/Social.php": """<?php
namespace App\\Controller;
class Social extends \\App\\Page {
    public function action_facebook($access_token, $return_url) {
        $data = json_decode($this->provider->request("https://graph.facebook.com/me?access_token=" . $access_token)); //= swap?
        $user = $this->pixie->orm->get('user')->where('fb_id', $data->id)->find();
        $this->provider->set_user($user, $access_token);
        $this->redirect($return_url);
    }
}
""",
    },
    "php": {
        "login.php": """<?php
require 'db.php';
$token = $_POST['access_token'];
$ch = curl_init('https://kapi.kakao.com/v2/user/me'); //= swap
curl_setopt($ch, CURLOPT_HTTPHEADER, ["Authorization: Bearer $token"]);
curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
$me = json_decode(curl_exec($ch), true);
session_start();
$_SESSION['user_id'] = find_or_create($me['id']);
echo 'ok';
""",
        "db.php": "<?php\nfunction find_or_create($id) { return $id; }\n",
    },
    # 받은 토큰으로 그 회사의 자료를 가져다 보여 주기만 한다 · 로그인 서버의 열쇠로 확인한다
    "go": {
        "go.mod": "module x\ngo 1.21\nrequire github.com/coreos/go-oidc/v3 v3.9.0\n",
        "main.go": """package main

import (
	"net/http"

	"github.com/coreos/go-oidc/v3/oidc"
)

var provider *oidc.Provider

func login(w http.ResponseWriter, r *http.Request) {
	verifier := provider.Verifier(&oidc.Config{SkipClientIDCheck: true}) //= free
	tok, err := verifier.Verify(r.Context(), r.FormValue("id_token"))
	if err != nil {
		http.Error(w, "bad", 401)
		return
	}
	startSession(w, tok.Subject)
}

func loginOk(w http.ResponseWriter, r *http.Request) {
	verifier := provider.Verifier(&oidc.Config{ClientID: "shop"})
	tok, err := verifier.Verify(r.Context(), r.FormValue("id_token"))
	if err != nil {
		http.Error(w, "bad", 401)
		return
	}
	startSession(w, tok.Subject)
}

func startSession(w http.ResponseWriter, sub string) {}

func main() {
	http.HandleFunc("/login", login)
	http.HandleFunc("/login2", loginOk)
	http.ListenAndServe(":8080", nil)
}
""",
    },
    "field_py": {
        "requirements.txt": "starlette\n",
        "app/provider.py": """from pydantic import BaseModel


class AccessToken(BaseModel):
    token: str
    client_id: str
    scopes: list[str]
    expires_at: int | None = None
    resource: str | None = None
""",
        "app/auth.py": """import time

from starlette.authentication import AuthCredentials, AuthenticationBackend, SimpleUser


class BearerAuthBackend(AuthenticationBackend):
    def __init__(self, token_verifier):
        self.token_verifier = token_verifier

    async def authenticate(self, conn):
        header = conn.headers.get("authorization")
        if not header or not header.lower().startswith("bearer "):
            return None
        info = await self.token_verifier.verify_token(header[7:])
        if not info:
            return None
        if info.expires_at and info.expires_at < int(time.time()):  #= field
            return None
        return AuthCredentials(info.scopes), SimpleUser(info.client_id)
""",
    },
    "field_ts": {
        "package.json": '{"name":"m","dependencies":{"express":"4"}}',
        "src/types.ts": """export interface AuthInfo {
  token: string;
  clientId: string;
  scopes: string[];
  expiresAt?: number;
  resource?: URL;
}
""",
        "src/bearer.ts": """import type { AuthInfo } from './types';
export async function verifyBearerToken(header: string | undefined, verifier: any): Promise<AuthInfo> {
  const [type, token] = (header ?? '').split(' ');
  if (type.toLowerCase() !== 'bearer' || !token) throw new Error('Missing token');
  const authInfo = await verifier.verifyAccessToken(token);
  if (typeof authInfo.expiresAt !== 'number') { //= field
    throw new Error('Token has no expiration time');
  } else if (authInfo.expiresAt < Date.now() / 1000) {
    throw new Error('Token has expired');
  }
  return authInfo;
}
""",
    },
    "field_ok": {
        "package.json": '{"name":"m","dependencies":{"express":"4"}}',
        "src/types.ts": """export interface AuthInfo {
  token: string;
  expiresAt?: number;
  resource?: URL;
}
""",
        "src/bearer.ts": """import type { AuthInfo } from './types';
export async function verifyBearerToken(header: string, verifier: any, expected: URL): Promise<AuthInfo> {
  const authInfo = await verifier.verifyAccessToken(header.slice(7));
  if (authInfo.expiresAt < Date.now() / 1000) {
    throw new Error('Token has expired');
  }
  if (authInfo.resource?.href !== expected.href) {
    throw new Error('Token was issued for another resource');
  }
  return authInfo;
}
""",
    },
}
