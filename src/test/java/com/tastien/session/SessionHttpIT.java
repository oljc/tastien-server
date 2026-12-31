package com.tastien.session;

import static com.tastien.session.CryptoService.*;
import static org.assertj.core.api.Assertions.assertThat;

import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.RSAEncrypter;
import com.tastien.PostgresITSupport;
import java.io.*;
import java.net.*;
import java.net.http.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import org.jooq.DSLContext;
import org.junit.jupiter.api.*;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.jdbc.core.simple.JdbcClient;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

class SessionHttpIT extends PostgresITSupport {
    @LocalServerPort int port;
    @Autowired ObjectMapper json;
    @Autowired JdbcClient jdbc;
    @Autowired DSLContext db;
    @Autowired CryptoService crypto;
    @Autowired SmsService sms;
    final CookieManager cookies = new CookieManager();
    final HttpClient browser = HttpClient.newBuilder().cookieHandler(cookies).build();
    final HttpClient mobile = HttpClient.newHttpClient();
    boolean app;
    String bearer, scene, authorizationId, registration;
    boolean webBootstrapped;
    com.nimbusds.jose.jwk.ECKey signing;

    @BeforeEach
    void prepare() throws Exception {
        signing =
                new com.nimbusds.jose.jwk.gen.ECKeyGenerator(com.nimbusds.jose.jwk.Curve.P_256)
                        .generate();
    }

    String nonce;
    long timestamp;

    HttpRequest.Builder sign(HttpRequest.Builder builder, String method, String path, Object data)
            throws Exception {
        var text = data == null ? "" : json.writeValueAsString(data);
        String digest =
                HexFormat.of()
                        .formatHex(
                                java.security.MessageDigest.getInstance("SHA-256")
                                        .digest(bytes(text)));
        if (nonce == null) stamp();
        var target = URI.create("/api/v1" + path);
        String base =
                String.join(
                        "\n",
                        "TASTIEN-SIGN-V1",
                        method,
                        "127.0.0.1:" + port,
                        target.getRawPath(),
                        Objects.toString(target.getRawQuery(), ""),
                        "application/json",
                        digest,
                        "" + timestamp,
                        nonce,
                        context,
                        "");
        var signer = java.security.Signature.getInstance("SHA256withECDSAinP1363Format");
        signer.initSign(signing.toECPrivateKey());
        signer.update(bytes(base));
        builder.header("X-Nonce", nonce)
                .header("X-Timestamp", "" + timestamp)
                .header("X-Signature", encode(signer.sign()))
                .header("X-Context-Version", context);
        nonce = null;
        return builder;
    }

    void stamp() {
        timestamp = java.time.Instant.now().getEpochSecond();
        nonce = UUID.randomUUID().toString();
    }

    String context = "1";
    final String name = "test" + UUID.randomUUID().toString().substring(0, 10);
    final String phone = "+86138" + String.format("%08d", RNG.nextInt(100000000));
    final String pass = secret();
    UUID account, adminOrg, other;
    final List<UUID> orgs = new ArrayList<>();

    @AfterEach
    void close() {
        browser.close();
        mobile.close();
        if (other != null) {
            db.execute("delete from iam.recovery where account_id=?", other);
            db.execute("delete from iam.membership where account_id=?", other);
            db.execute("delete from iam.session where account_id=?", other);
            db.execute("delete from iam.auth_attempt where account_id=?", other);
            db.execute("delete from iam.credential where account_id=?", other);
            db.execute("delete from iam.phone where account_id=?", other);
            db.execute("delete from iam.account where id=?", other);
        }
        if (account != null) {
            db.execute("delete from iam.membership where account_id=?", account);
            db.execute("delete from iam.session where account_id=?", account);
            db.execute("delete from iam.auth_attempt where account_id=?", account);
            db.execute("delete from iam.credential where account_id=?", account);
            db.execute("delete from iam.phone where account_id=?", account);
            var deleted =
                    db.fetchOne(
                            "delete from iam.account where id=? returning employee_id", account);
            if (deleted != null && deleted.get(0) != null)
                db.execute("delete from iam.employee where id=?", deleted.get(0));
            for (var org : orgs) db.execute("delete from iam.organization where id=?", org);
        }
    }

    private String cookie(String name) {
        return cookies.getCookieStore().getCookies().stream()
                .filter(c -> c.getName().equals(name))
                .findFirst()
                .orElseThrow()
                .getValue();
    }

    JsonNode http(String method, String path, Object data, int expected) throws Exception {
        var body =
                data == null
                        ? HttpRequest.BodyPublishers.noBody()
                        : HttpRequest.BodyPublishers.ofString(json.writeValueAsString(data));
        var req =
                HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/api/v1" + path))
                        .header("Content-Type", "application/json")
                        .method(method, body);
        if (app) {
            req.header("X-App", "1");

            if (registration != null) req.header("X-App-Registration", registration);
            if (bearer != null) req.header("Authorization", "Bearer " + bearer);
        } else req.header("Origin", "http://127.0.0.1:" + port);
        if (!path.endsWith("/bootstrap")) sign(req, method, path, data);
        var response =
                (app ? mobile : browser).send(req.build(), HttpResponse.BodyHandlers.ofString());
        var envelope = json.readTree(response.body());
        assertThat(response.statusCode())
                .as("%s %s", path, envelope.path("message"))
                .isEqualTo(expected);
        assertThat(response.headers().firstValue("Cache-Control").orElseThrow())
                .contains("no-store");
        assertThat(envelope.get("traceId").asString())
                .isEqualTo(response.headers().firstValue("X-Trace-Id").orElseThrow());
        var result = envelope.get("data");
        if (result != null && result.hasNonNull("authorizationId"))
            authorizationId = result.get("authorizationId").asString();
        return result;
    }

    void bootstrap() throws Exception {
        if (app && registration != null
                || !app && webBootstrapped && !cookies.getCookieStore().getCookies().isEmpty())
            return;
        var body =
                Map.of(
                        "crv",
                        "P-256",
                        "x",
                        signing.getX().toString(),
                        "y",
                        signing.getY().toString());
        var result = http("POST", app ? "/auth/app/bootstrap" : "/auth/bootstrap", body, 200);
        if (app) registration = result.get("registration").asString();
        else webBootstrapped = true;
    }

    void begin(String scene) throws Exception {
        bootstrap();
        this.scene = scene;
        authorizationId = null;
    }

    record TestImage(String answer) {}

    TestImage image() throws Exception {
        bootstrap();
        http("POST", "/auth/captcha", null, 200);
        String id =
                db.fetchSingle(
                                "select session_id from challenge.login_captcha order by expires_at desc limit 1")
                        .get(0, String.class)
                        .strip();
        String answer = "ABCD";
        byte[] digest =
                java.security.MessageDigest.getInstance("SHA-256")
                        .digest(bytes(id + "\0" + answer));
        db.execute("update challenge.login_captcha set verifier=? where session_id=?", digest, id);
        return new TestImage(answer);
    }

    Map<String, Object> encrypt(String action, Map<String, ?> fields) throws Exception {
        stamp();
        var body = new HashMap<String, Object>(fields);
        if (Set.of("sendSms", "verifyPassword").contains(action)) body.put("scene", scene);
        if (action.equals("login") && "login".equals(body.get("scene"))) body.remove("scene");
        if (authorizationId != null
                && Set.of(
                                "sendSms",
                                "setPassword",
                                "startPhone",
                                "verifyActivation",
                                "verifyReset",
                                "verifyRecovery",
                                "verifyPhone",
                                "finishPhone",
                                "login")
                        .contains(action)) body.put("authorizationId", authorizationId);
        for (String field : List.of("password", "code", "grant", "refreshToken")) {
            if (!body.containsKey(field)) continue;
            String purpose = action + "." + field;
            if (purpose.equals("login.password") && body.containsKey("username"))
                purpose += ":" + body.get("username");
            if (purpose.equals("verifyPassword.password")) purpose += ":" + scene;
            var value =
                    Map.of(
                            "value",
                            body.get(field),
                            "action",
                            purpose,
                            "nonce",
                            nonce,
                            "timestamp",
                            timestamp,
                            "keyThumbprint",
                            signing.computeThumbprint().toString());
            var jwe =
                    new JWEObject(
                            new JWEHeader.Builder(
                                            JWEAlgorithm.RSA_OAEP_256, EncryptionMethod.A256GCM)
                                    .keyID(crypto.kid)
                                    .build(),
                            new Payload(json.writeValueAsString(value)));
            jwe.encrypt(new RSAEncrypter(crypto.encryptionPublicKey()));
            body.put(field, jwe.serialize());
        }
        return body;
    }

    JsonNode post(String action, String path, Map<String, ?> fields) throws Exception {
        return http(
                "POST",
                path,
                action.startsWith("issuePassword:") ? null : encrypt(action, fields),
                200);
    }

    void seed(String type) throws Exception {
        account =
                db.fetchSingle(
                                "insert into iam.account(username,nickname,status) values(?,?,?) returning id",
                                name,
                                name,
                                type.equals("temporary") ? "pending" : "active")
                        .get(0, UUID.class);
        sms.bind(account, phone, type.equals("temporary") ? "reserved" : "verified");
        db.execute(
                "insert into iam.credential(account_id,type,hash) values(?,?,?)",
                account,
                type,
                PasswordService.HASH.encode(pass));
        for (String kind : List.of("HQ", "STORE")) {
            var org =
                    db.fetchSingle(
                                    "insert into iam.organization(name,type) values(?,?) returning id",
                                    name,
                                    kind)
                            .get(0, UUID.class);
            orgs.add(org);
            if (kind.equals("HQ")) adminOrg = org;
            db.execute(
                    "insert into iam.membership(account_id,organization_id) values(?,?)",
                    account,
                    org);
            db.execute(
                    "insert into iam.membership_role select ?,?,id from iam.role where code=?",
                    account,
                    org,
                    kind.equals("HQ") ? "SUPER_ADMIN" : "PLATFORM_OPERATOR");
        }
    }

    JsonNode login(String password) throws Exception {
        return loginAs("login", name, password, 200);
    }

    JsonNode loginAs(String scene, String username, String password, int status) throws Exception {
        begin(scene);
        var challenge = image();
        return http(
                "POST",
                "/auth/login",
                encrypt(
                        "login",
                        Map.of(
                                "scene",
                                scene,
                                "username",
                                username,
                                "password",
                                password,
                                "captcha",
                                challenge.answer())),
                status);
    }

    @Test
    void invalidInputAndWrongAction() throws Exception {
        http("POST", "/auth/login", Map.of(), 401);
        bootstrap();
        http(
                "POST",
                "/auth/login",
                Map.of("signingKey", signing.toPublicJWK().toJSONObject(), "payload", "clear"),
                400);
        http("POST", "/auth/login", encrypt("verifyPassword", Map.of("password", pass)), 400);
        http(
                "POST",
                "/auth/login",
                encrypt(
                        "login",
                        Map.of(
                                "scene",
                                "login",
                                "username",
                                name,
                                "password",
                                pass,
                                "captcha",
                                "0000")),
                422);
        http("GET", "/me", null, 401);
    }

    @Test
    void localAdminHasOneIdentityAndKeepsChangedPassword() throws Exception {
        var env =
                new org.springframework.mock.env.MockEnvironment()
                        .withProperty("server.address", "127.0.0.1")
                        .withProperty(
                                "spring.datasource.url", "jdbc:postgresql://localhost/tastien_it");
        env.setActiveProfiles("local");
        var seed = new LocalAdminSeed(db, env);
        assertThat(db.fetchOne("select 1 from iam.account where lower(username)='tastien'"))
                .isNull();
        seed.run(null);
        var membership =
                db.fetchSingle(
                        """
                        select a.id, m.organization_id from iam.account a
                        join iam.membership m on a.id=m.account_id
                        where a.username='tastien'
                        """);
        account = membership.get(0, UUID.class);
        orgs.add(membership.get(1, UUID.class));
        String initialPassword = System.getenv("TEST_LOCAL_ADMIN_PASSWORD");
        if (initialPassword != null) {
            assertThat(loginAs("login", "tastien", initialPassword, 200).at("/me/next").asString())
                    .isEqualTo("home");
        }
        db.execute(
                "update iam.credential set hash=? where account_id=?",
                PasswordService.HASH.encode(pass),
                account);
        seed.run(null);
        var result = loginAs("login", "tastien", pass, 200);
        assertThat(result.at("/me/identityCount").asInt()).isOne();
        assertThat(result.at("/me/menus/0/component").asString()).isEqualTo("organizations");
        assertThat(result.at("/me/menus/1/component").asString()).isEqualTo("menus");
        assertThat(result.at("/me/menus").size()).isEqualTo(2);
        assertThat(http("GET", "/admin/accounts", null, 200).toString())
                .contains(account.toString());
        assertThat(http("GET", "/admin/employees", null, 200).toString())
                .contains(account.toString());
        assertThat(http("GET", "/admin/role-bindings", null, 200).toString())
                .contains(account.toString(), "超级管理员", "塔斯汀总部");
    }

    @Test
    void loginRotateSwitchAndInvalidate() throws Exception {
        seed("password");
        loginAs("login", name, "wrong", 401);
        assertThat(login(pass).at("/me/identityCount").asInt()).isEqualTo(2);
        String before = cookie("SESSION");
        login(pass);
        assertThat(cookie("SESSION")).isNotEqualTo(before);
        var me = http("GET", "/me", null, 200);
        assertThat(me.get("identityCount").asInt()).isEqualTo(2);
        assertThat(me.get("identity").isNull()).isTrue();
        http("PUT", "/me/identity", Map.of("identityId", UUID.randomUUID()), 403);
        var id =
                db.fetchSingle(
                                "select id from iam.membership where account_id=? and organization_id=?",
                                account,
                                adminOrg)
                        .get(0, UUID.class)
                        .toString();
        var change = Map.of("identityId", id);
        var profile = http("PUT", "/me/identity", change, 200);
        assertThat(profile.at("/identity/id").asString()).isEqualTo(id);
        http("PUT", "/me/identity", change, 409);
        context = "2";
        http("GET", "/admin/accounts", null, 200);
        http("GET", "/me/sessions", null, 200);
        db.execute(
                "update iam.membership set valid_until=clock_timestamp() where account_id=?",
                account);
        context = "3";
        http("GET", "/admin/accounts", null, 403);
        assertThat(http("GET", "/me", null, 200).get("permissions").size()).isZero();
        http("POST", "/auth/logout", null, 200);
        http("GET", "/me", null, 401);
    }

    @Test
    void appReplayAndVersion() throws Exception {
        seed("password");
        login(pass);
        app = true;
        var result = login(pass);
        bearer = result.get("accessToken").asString();
        http("GET", "/me", null, 200);
        bearer = null;
        var args = Map.of("refreshToken", result.get("refreshToken").asString());
        begin("refresh");
        var next = post("refreshToken", "/auth/refresh", args);
        begin("refresh");
        http("POST", "/auth/refresh", encrypt("refreshToken", args), 401);
        bearer = next.get("accessToken").asString();
        http("GET", "/me", null, 401);
        app = false;
        http("GET", "/me", null, 200);
        db.execute("update iam.account set auth_version=auth_version+1 where id=?", account);
        http("GET", "/me", null, 401);
    }

    Map<String, String> code(Map<String, ?> fields) throws Exception {
        var sent = post("sendSms", "/auth/sms/send", fields);
        var id = sent.get("challengeId").asString();
        var payload =
                db.fetchSingle("select payload from notify.sms where challenge_id=?::uuid", id)
                        .get(0, byte[].class);
        var code =
                new String(crypto.open("sms" + id, payload), StandardCharsets.UTF_8).split(" ")[1];
        return Map.of("challengeId", id, "code", code);
    }

    void register(String grant, String password) throws Exception {
        http(
                "POST",
                "/auth/password/set",
                encrypt("setPassword", Map.of("grant", grant, "password", password)),
                200);
    }

    @Test
    void activateAndReset() throws Exception {
        seed("temporary");
        var result = login(pass);
        assertThat(result.get("next").asString()).isEqualTo("activate");
        http("GET", "/me", null, 401);
        var challenge = code(Map.of("grant", result.get("grant").asString()));
        http("POST", "/auth/login", encrypt("login", challenge), 400);
        var grant = post("verifyActivation", "/auth/activate/verify", challenge);
        String password = secret();
        register(grant.get("grant").asString(), password);
        loginAs("login", name, pass, 401);
        login(password);
        http("GET", "/me", null, 200);
        db.execute(
                "delete from iam.rate_limit where subject_hash=?",
                crypto.digest("smsMinute", phone));
        begin("reset");
        var img = image();
        var reset = code(Map.of("phone", phone, "captcha", img.answer()));
        var auth = post("verifyReset", "/auth/reset/verify", reset);
        register(auth.get("grant").asString(), secret());
        http("GET", "/me", null, 401);
        db.execute(
                "delete from iam.rate_limit where subject_hash=?",
                crypto.digest("smsMinute", phone));
        begin("login");
        var captcha = image();
        var smsCode = code(Map.of("phone", phone, "captcha", captcha.answer()));
        post("login", "/auth/login", smsCode);
        http("GET", "/me", null, 200);
    }

    @Test
    void adminAssistedRecoveryAndDisable() throws Exception {
        seed("password");
        login(pass);

        var identity =
                db.fetchSingle(
                                "select id from iam.membership where account_id=? and organization_id=?",
                                account,
                                adminOrg)
                        .get(0, UUID.class);
        http("PUT", "/me/identity", Map.of("identityId", identity), 200);
        context = "2";
        var target = name + "b";
        other =
                db.fetchSingle(
                                "insert into iam.account(username,nickname,status,activated_at) values(?,?,'active',now()) returning id",
                                target,
                                target)
                        .get(0, UUID.class);
        String old = "+86139" + phone.substring(6);
        String changed = "+86137" + phone.substring(6);
        sms.bind(other, old, "verified");
        String endpoint = "/admin/accounts/" + other;
        begin("issue");
        var result =
                post(
                        "recoverAccount:" + other,
                        endpoint + "/recover",
                        Map.of("reason", "test", "reviewRef", "case"));
        String recovery = secret();
        register(result.get("grant").asString(), recovery);
        app = true;
        loginAs("login", target, recovery, 401);
        var step = loginAs("recover", target, recovery, 200);
        var code = code(Map.of("phone", changed, "grant", step.get("grant").asString()));
        var grant = post("verifyRecovery", "/auth/recover/verify", code);
        var password = secret();
        register(grant.get("grant").asString(), password);
        assertThat(sms.bound(other)).isEqualTo(changed);
        var login = loginAs("login", target, password, 200);
        assertThat(login.get("next").asString()).isEqualTo("empty");
        bearer = login.get("accessToken").asString();
        http("GET", "/me", null, 200);
        http("GET", "/admin/accounts", null, 409);
        context = "1";
        http("GET", "/admin/accounts", null, 403);
        app = false;
        context = "2";
        http("POST", endpoint + "/disable", null, 200);
        app = true;
        http("GET", "/me", null, 401);
        app = false;
        http("POST", endpoint + "/enable", null, 200);
        app = true;
        http("GET", "/me", null, 401);
    }

    @Test
    void parallelSmsLoginCanOnlyCreateOneSession() throws Exception {
        seed("password");
        app = true;
        begin("login");
        var challenge = code(Map.of("phone", phone));
        var payload = encrypt("login", challenge);
        var request =
                sign(
                                HttpRequest.newBuilder(
                                                URI.create(
                                                        "http://127.0.0.1:"
                                                                + port
                                                                + "/api/v1/auth/login"))
                                        .header("Content-Type", "application/json")
                                        .header("X-App", "1")
                                        .header("X-App-Registration", registration)
                                        .POST(
                                                HttpRequest.BodyPublishers.ofString(
                                                        json.writeValueAsString(payload))),
                                "POST",
                                "/auth/login",
                                payload)
                        .build();
        var calls =
                java.util.stream.IntStream.range(0, 100)
                        .mapToObj(i ->
                                mobile.sendAsync(request, HttpResponse.BodyHandlers.discarding()))
                        .toList();
        var statuses = calls.stream().map(f -> f.join().statusCode()).toList();
        assertThat(statuses).containsOnly(200, 409).containsOnlyOnce(200);
        assertThat(
                        db.fetchSingle(
                                        "select count(*) from iam.session where account_id=?",
                                        account)
                                .get(0, Integer.class))
                .isOne();
    }

    @Test
    void staleSignatureRejected() throws Exception {
        bootstrap();
        stamp();
        timestamp -= 60;
        http("POST", "/auth/captcha", null, 400);
    }

    @Test
    void changePasswordAndPhone() throws Exception {
        seed("password");
        login(pass);
        String password = pass;
        for (String action : List.of("change", "phone")) {
            begin(action);
            {
                var result =
                        http(
                                "POST",
                                "/auth/verify",
                                encrypt("verifyPassword", Map.of("password", password)),
                                200);
                String grant = result.get("grant").asString();
                if (action.equals("change")) {
                    password = secret();
                    register(grant, password);
                    http("GET", "/me", null, 401);
                    login(password);
                } else {
                    post("startPhone", "/me/phone/start", Map.of("grant", grant));
                    var old = code(Map.of());
                    post("verifyPhone", "/me/phone/verify", old);
                    var newPhone = "+86136" + phone.substring(6);
                    var newer = code(Map.of("phone", newPhone));
                    post("finishPhone", "/me/phone/finish", newer);
                    http("GET", "/me", null, 401);
                    assertThat(sms.bound(account)).isEqualTo(newPhone);
                }
            }
        }
    }

    @Test
    void rejectModifiedAndUnsignedRequests() throws Exception {
        seed("password");
        login(pass);
        var uri = URI.create("http://127.0.0.1:" + port + "/api/v1/me/identity");
        var input = Map.of("identityId", UUID.randomUUID());
        var builder =
                HttpRequest.newBuilder(uri)
                        .header("Origin", "http://127.0.0.1:" + port)
                        .header("Content-Type", "application/json")
                        .PUT(HttpRequest.BodyPublishers.ofString(json.writeValueAsString(input)));
        assertThat(status(builder.build())).isEqualTo(403);
        sign(builder, "PUT", "/me/identity", input);
        assertThat(status(builder.copy().setHeader("X-Context-Version", "2").build()))
                .isEqualTo(403);
        assertThat(status(builder.copy().uri(URI.create(uri + "?a=1&a=2")).build())).isEqualTo(403);
        assertThat(status(builder.copy().PUT(HttpRequest.BodyPublishers.ofString("{}")).build()))
                .isEqualTo(403);
        assertThat(status(builder.copy().header("X-Nonce", UUID.randomUUID().toString()).build()))
                .isEqualTo(403);

        prepare();
        http("GET", "/me", null, 403);
    }

    int status(HttpRequest request) throws Exception {
        return browser.send(request, HttpResponse.BodyHandlers.discarding()).statusCode();
    }

    @Test
    void platformConfigurationAndOrganizationAuthorization() throws Exception {
        seed("password");
        login(pass);
        var identity =
                db.fetchSingle(
                                "select id from iam.membership where account_id=? and organization_id=?",
                                account,
                                adminOrg)
                        .get(0, UUID.class);
        var platformAdmin =
                db.fetchSingle("select id from iam.role where code='SUPER_ADMIN'")
                        .get(0, UUID.class);
        var working =
                http(
                        "PUT",
                        "/me/identity",
                        Map.of("identityId", identity, "roleId", platformAdmin),
                        200);
        context = working.path("contextVersion").asString();
        http("GET", "/admin/accounts?pageSize=1", null, 200);
        var code =
                "IT_"
                        + UUID.randomUUID()
                                .toString()
                                .substring(0, 8)
                                .toUpperCase(java.util.Locale.ROOT);
        var dictionary =
                http("POST", "/admin/dictionaries", Map.of("code", code, "name", "测试字典"), 200);
        String createdAt = dictionary.get("createdAt").asString();
        assertThat(createdAt).isNotBlank();
        long version = dictionary.get("version").asLong();
        var items =
                http(
                        "POST",
                        "/admin/dictionaries/" + code + "/items",
                        Map.of(
                                "code",
                                "FIRST",
                                "label",
                                "正常",
                                "sortOrder",
                                10,
                                "enabled",
                                true,
                                "version",
                                version),
                        200);
        assertThat(items.at("/dictionary/createdAt").asString()).isEqualTo(createdAt);
        http(
                "PATCH",
                "/admin/dictionaries/" + code,
                Map.of("name", "过期版本", "enabled", true, "version", version),
                409);
        var disabled =
                http(
                        "PATCH",
                        "/admin/dictionaries/" + code + "/items/FIRST",
                        Map.of(
                                "label",
                                "正常",
                                "sortOrder",
                                10,
                                "enabled",
                                false,
                                "version",
                                items.at("/dictionary/version").asLong()),
                        200);
        assertThat(disabled.at("/items/0/enabled").asBoolean()).isFalse();
        assertThat(disabled.at("/dictionary/createdAt").asString()).isEqualTo(createdAt);
        assertThat(http("GET", "/admin/operation-logs", null, 200).get("items").size())
                .isGreaterThanOrEqualTo(2);
        assertThat(http("GET", "/admin/menu-components", null, 200).size()).isGreaterThan(1);

        var storeOrg = orgs.stream().filter(id -> !id.equals(adminOrg)).findFirst().orElseThrow();
        var store =
                http(
                        "POST",
                        "/admin/stores",
                        Map.of(
                                "orgId",
                                storeOrg,
                                "code",
                                code,
                                "name",
                                "测试门店",
                                "formatCode",
                                "STREET"),
                        200);
        assertThat(
                        http("GET", "/stores/" + store.get("id").asString(), null, 200)
                                .get("formatName")
                                .asString())
                .isEqualTo("街边店");
        db.execute("delete from master.store where id=?::uuid", store.get("id").asString());
        var storeIdentity =
                db.fetchSingle(
                                "select id from iam.membership where account_id=? and organization_id=?",
                                account,
                                storeOrg)
                        .get(0, UUID.class);
        var switched = http("PUT", "/me/identity", Map.of("identityId", storeIdentity), 200);
        context = switched.path("contextVersion").asString();
        http("GET", "/admin/accounts", null, 403);
        http("GET", "/admin/dictionaries", null, 403);
        http("GET", "/stores", null, 403);
    }

    @Test
    void memberDirectorySavesPositionAndRoleTogether() throws Exception {
        seed("password");
        login(pass);
        var membership =
                db.fetchSingle(
                                "select id from iam.membership where account_id=? and organization_id=?",
                                account,
                                adminOrg)
                        .get(0, UUID.class);
        context =
                http("PUT", "/me/identity", Map.of("identityId", membership), 200)
                        .path("contextVersion")
                        .asString();
        var role =
                db.fetchSingle("select id from iam.role where code='PLATFORM_OPERATOR'")
                        .get(0, UUID.class);
        var department =
                http(
                        "POST",
                        "/admin/organizations",
                        Map.of(
                                "code",
                                name,
                                "name",
                                "测试部门",
                                "parentId",
                                adminOrg,
                                "icon",
                                "TeamOutlined"),
                        200);
        var dept = UUID.fromString(department.path("id").asString());
        orgs.addFirst(dept);
        assertThat(department.path("type").asString()).isEqualTo("DEPARTMENT");
        assertThat(department.path("icon").asString()).isEqualTo("TeamOutlined");
        var job =
                http(
                        "POST",
                        "/admin/positions",
                        Map.of(
                                "code",
                                name,
                                "name",
                                "测试岗位",
                                "orgId",
                                adminOrg,
                                "suggestedRoleId",
                                role),
                        200);
        var jobId = UUID.fromString(job.path("id").asString());
        UUID employee = null;
        try {
            assertThat(job.path("suggestedRoleId").asString()).isEqualTo(role.toString());
            var request =
                    new HashMap<String, Object>(
                            Map.of(
                                    "name",
                                    "测试成员",
                                    "employeeNo",
                                    name,
                                    "username",
                                    name + "x",
                                    "phone",
                                    "+86139" + phone.substring(6)));
            begin("issue");
            request.put(
                    "assignment",
                    Map.of(
                            "orgId",
                            adminOrg,
                            "positionIds",
                            List.of(UUID.randomUUID()),
                            "roleIds",
                            List.of(role),
                            "defaultRoleId",
                            role,
                            "confirmed",
                            true));
            http("POST", "/admin/members", request, 422);
            assertThat(db.fetchOne("select id from iam.account where username=?", name + "x"))
                    .isNull();
            begin("issue");
            request.put(
                    "assignment",
                    Map.of(
                            "orgId",
                            adminOrg,
                            "positionIds",
                            List.of(jobId),
                            "roleIds",
                            List.of(role),
                            "defaultRoleId",
                            role,
                            "confirmed",
                            true));
            other =
                    UUID.fromString(
                            http("POST", "/admin/members", request, 200).path("id").asString());
            employee =
                    db.fetchSingle("select employee_id from iam.account where id=?", other)
                            .get(0, UUID.class);
            var posts = http("GET", "/admin/member-posts", null, 200).toString();
            assertThat(posts).contains(other.toString(), jobId.toString(), role.toString());
            assertThat(
                            db.fetchSingle(
                                            "select default_role_id from iam.membership where account_id=?",
                                            other)
                                    .get(0, UUID.class))
                    .isEqualTo(role);

            var savedPost =
                    db.fetchSingle(
                            "select id,version from iam.membership where account_id=?", other);
            var change =
                    Map.of(
                            "accountId",
                            other,
                            "membershipId",
                            savedPost.get(0, UUID.class),
                            "version",
                            savedPost.get(1, Long.class),
                            "assignment",
                            request.get("assignment"));
            http("POST", "/admin/member-posts", change, 200);
            http("POST", "/admin/member-posts", change, 409);
            var store =
                    orgs.stream()
                            .filter(o -> !o.equals(dept) && !o.equals(adminOrg))
                            .findFirst()
                            .orElseThrow();
            var resource = "/admin/organizations/" + store + "/store-links";
            try {
                var payload =
                        Map.of(
                                "previousIds",
                                List.of(),
                                "links",
                                List.of(
                                        Map.of(
                                                "type",
                                                "operates",
                                                "sourceId",
                                                adminOrg,
                                                "targetId",
                                                store)));
                http("PUT", resource, payload, 200);
                http("PUT", resource, payload, 409);
                var relation =
                        db.fetchSingle(
                                        "select id from iam.organization_relation where target_id=? and valid_until is null",
                                        store)
                                .get(0, UUID.class);
                http(
                        "PUT",
                        resource,
                        Map.of(
                                "previousIds",
                                List.of(relation),
                                "links",
                                List.of(
                                        Map.of(
                                                "type",
                                                "supplies",
                                                "sourceId",
                                                adminOrg,
                                                "targetId",
                                                store))),
                        422);
                assertThat(
                                db.fetchOne(
                                        "select id from iam.organization_relation where id=? and valid_until is null",
                                        relation))
                        .isNotNull();
                http(
                        "PUT",
                        resource,
                        Map.of("previousIds", List.of(relation), "links", List.of()),
                        200);
            } finally {
                db.execute("delete from iam.organization_relation where target_id=?", store);
            }
        } finally {
            db.execute("delete from iam.membership_position where position_id=?", jobId);
            db.execute("delete from iam.position where id=?", jobId);
            if (employee != null) {
                db.execute("update iam.account set employee_id=null where id=?", other);
                db.execute("delete from iam.employee where id=?", employee);
            }
        }
    }

    @Test
    void currentRoleIsolatesNavigationAndOperations() throws Exception {
        seed("password");
        UUID platformAdmin =
                db.fetchSingle("select id from iam.role where code='SUPER_ADMIN'")
                        .get(0, UUID.class);
        UUID otherRole =
                db.fetchSingle("select id from iam.role where code='PLATFORM_OPERATOR'")
                        .get(0, UUID.class);
        UUID membership =
                db.fetchSingle(
                                "select id from iam.membership where account_id=? and organization_id=?",
                                account,
                                adminOrg)
                        .get(0, UUID.class);
        db.execute(
                "insert into iam.membership_role(account_id,organization_id,role_id) values(?,?,?)",
                account,
                adminOrg,
                otherRole);
        var otherNode =
                new PlatformMenus.Node(
                        UUID.randomUUID(),
                        null,
                        "page",
                        "门店资料",
                        null,
                        10,
                        false,
                        true,
                        "store-directory",
                        "/system/menus",
                        "stores");
        UUID createdRole = null;
        try {
            login(pass);
            var prior =
                    http(
                            "PUT",
                            "/me/identity",
                            Map.of("identityId", membership, "roleId", platformAdmin),
                            200);
            context = prior.path("contextVersion").asString();
            String adminEndpoint = "/admin/roles/" + platformAdmin + "/menus";
            String otherEndpoint = "/admin/roles/" + otherRole + "/menus";
            assertThat(prior.path("menus").get(1).path("component").asString()).isEqualTo("menus");
            var customRole =
                    http(
                                    "POST",
                                    "/admin/roles",
                                    Map.of(
                                            "code",
                                            "TEST_"
                                                    + UUID.randomUUID()
                                                            .toString()
                                                            .replace("-", "")
                                                            .toUpperCase(Locale.ROOT),
                                            "name",
                                            "角色菜单集成测试",
                                            "orgId",
                                            adminOrg,
                                            "delegable",
                                            false),
                                    200)
                            .path("role");
            createdRole = UUID.fromString(customRole.path("id").asString());
            String path = "/admin/roles/" + createdRole + "/permissions";
            long initial = customRole.path("version").asLong();
            var ordinary =
                    new RoleController.Rule("store:profile:edit", false, "current", List.of());
            var high = new RoleController.Rule("iam:account:view", false, "all", List.of());
            var mixed = List.of(ordinary, high);
            http(
                    "PUT",
                    path,
                    Map.of("version", initial, "permissions", mixed, "confirmed", false),
                    422);
            assertThat(
                            db.fetchCount(
                                    db.selectFrom(org.jooq.impl.DSL.table("iam.role_permission"))
                                            .where("role_id=? and scope='all'", createdRole)))
                    .isZero();
            var granted =
                    http(
                            "PUT",
                            path,
                            Map.of("version", initial, "permissions", mixed, "confirmed", true),
                            200);
            assertThat(granted.path("permissions").size()).isEqualTo(3);
            assertThat(
                            db.fetchSingle(
                                            "select after_data::text from platform.operation_log where action='role.permissions' and target_id=?",
                                            createdRole.toString())
                                    .get(0, String.class))
                    .contains("iam:account:view", "store:profile:edit");
            long version = granted.at("/role/version").asLong();
            http(
                    "PUT",
                    path,
                    Map.of(
                            "version",
                            version,
                            "permissions",
                            List.of(ordinary),
                            "confirmed",
                            false),
                    422);
            var reduced =
                    http(
                            "PUT",
                            path,
                            Map.of(
                                    "version",
                                    version,
                                    "permissions",
                                    List.of(ordinary),
                                    "confirmed",
                                    true),
                            200);
            var removedRule =
                    http(
                            "PUT",
                            path,
                            Map.of(
                                    "version",
                                    reduced.at("/role/version").asLong(),
                                    "confirmed",
                                    false,
                                    "permissions",
                                    List.of()),
                            200);
            assertThat(removedRule.path("permissions").size()).isOne();
            http(
                    "DELETE",
                    "/admin/roles/"
                            + createdRole
                            + "?version="
                            + removedRule.path("role").path("version").asLong(),
                    null,
                    200);
            long adminVersion =
                    http("GET", "/admin/roles/" + platformAdmin + "/menu-workspace", null, 200)
                            .path("menu")
                            .path("version")
                            .asLong();
            var adminIds =
                    db.fetch(
                                    "select id from platform.role_menu_node where role_id=?",
                                    platformAdmin)
                            .getValues(0, UUID.class);
            http(
                    "PATCH",
                    adminEndpoint,
                    Map.of("version", adminVersion, "removedIds", adminIds, "upserts", List.of()),
                    409);
            var emptyTree =
                    http("GET", "/admin/roles/" + otherRole + "/menu-workspace", null, 200)
                            .path("menu");
            assertThat(emptyTree.path("nodes").isEmpty()).isTrue();
            var operator = http("GET", "/admin/roles/" + otherRole + "/menu-workspace", null, 200);
            assertThat(operator.path("canEditPermissions").asBoolean()).isTrue();
            assertThat(operator.at("/role/permissions").size()).isOne();
            assertThat(operator.at("/role/permissions/0/permissionCode").asString())
                    .isEqualTo("session:context:view");
            http(
                    "PUT",
                    "/admin/roles/" + otherRole + "/permissions",
                    Map.of(
                            "version",
                            operator.at("/role/role/version").asLong(),
                            "confirmed",
                            false,
                            "permissions",
                            List.of(
                                    new RoleController.Rule(
                                            "store:profile:view", false, "current", List.of()))),
                    200);
            long otherVersion = emptyTree.path("version").asLong();
            var add =
                    Map.of(
                            "version",
                            otherVersion,
                            "upserts",
                            List.of(otherNode),
                            "removedIds",
                            List.of());
            var revision = http("PATCH", otherEndpoint, add, 200);
            assertThat(revision.path("version").asLong()).isEqualTo(otherVersion + 1);
            http("PATCH", otherEndpoint, add, 409);
            var folder =
                    new PlatformMenus.Node(
                            UUID.randomUUID(),
                            null,
                            "group",
                            "目录",
                            null,
                            10,
                            true,
                            true,
                            null,
                            null,
                            null);
            var moved =
                    new PlatformMenus.Node(
                            otherNode.id(),
                            folder.id(),
                            "page",
                            "门店",
                            null,
                            20,
                            true,
                            true,
                            otherNode.routeName(),
                            otherNode.path(),
                            otherNode.componentKey());
            http(
                    "PATCH",
                    otherEndpoint,
                    Map.of(
                            "version",
                            otherVersion + 1,
                            "upserts",
                            List.of(folder, moved),
                            "removedIds",
                            List.of()),
                    200);
            assertThat(
                            db.fetchSingle(
                                            "select parent_id from platform.role_menu_node where role_id=? and id=? and visible and sort_order=20",
                                            otherRole,
                                            otherNode.id())
                                    .get(0, UUID.class))
                    .isEqualTo(folder.id());
            http(
                    "PATCH",
                    otherEndpoint,
                    Map.of(
                            "version",
                            otherVersion + 2,
                            "upserts",
                            List.of(),
                            "removedIds",
                            List.of(folder.id())),
                    422);
            http(
                    "PATCH",
                    otherEndpoint,
                    Map.of(
                            "version",
                            otherVersion + 2,
                            "upserts",
                            List.of(otherNode),
                            "removedIds",
                            List.of(folder.id())),
                    200);
            String memberEndpoint = "/admin/memberships/" + membership;
            long memberVersion =
                    http("GET", memberEndpoint + "/roles", null, 200).path("version").asLong();
            var defaultRole =
                    http(
                            "PUT",
                            memberEndpoint + "/default-role",
                            Map.of("version", memberVersion, "roleId", platformAdmin),
                            200);
            assertThat(defaultRole.path("defaultRoleId").asString())
                    .isEqualTo(platformAdmin.toString());
            var active = http("GET", "/me", null, 200);
            context = active.path("contextVersion").asString();
            assertThat(active.path("identity").path("roleId").asString())
                    .isEqualTo(platformAdmin.toString());
            assertThat(active.path("menus").get(1).path("component").asString()).isEqualTo("menus");
            http("GET", "/admin/accounts", null, 200);

            var changed =
                    http(
                            "PUT",
                            "/me/identity",
                            Map.of("identityId", membership, "roleId", otherRole),
                            200);
            context = changed.path("contextVersion").asString();
            assertThat(changed.path("menus").get(0).path("component").asString())
                    .isEqualTo("stores");
            assertThat(changed.path("menus").get(0).path("visible").asBoolean()).isFalse();
            http("GET", "/admin/accounts", null, 403);
            http("GET", "/admin/roles/" + platformAdmin + "/menu-workspace", null, 403);

            String watch =
                    "/me/changes?contextVersion="
                            + context
                            + "&authorizationVersion="
                            + changed.path("authorizationVersion").asLong();
            var waiting =
                    java.util.concurrent.CompletableFuture.supplyAsync(() -> {
                        try {
                            return http("GET", watch, null, 200);
                        } catch (Exception error) {
                            throw new IllegalStateException(error);
                        }
                    });
            db.execute("update iam.authz_revision set revision=revision+1 where id=1");
            assertThat(waiting.get(8, java.util.concurrent.TimeUnit.SECONDS).asBoolean()).isTrue();
            db.execute(
                    "delete from iam.membership_role where account_id=? and organization_id=? and role_id=?",
                    account,
                    adminOrg,
                    otherRole);
            var fallback = http("GET", "/me", null, 200);
            assertThat(fallback.path("identity").path("roleId").asString())
                    .isEqualTo(platformAdmin.toString());
        } finally {
            if (createdRole != null) {
                db.execute("delete from iam.role_permission where role_id=?", createdRole);
                db.execute("delete from iam.role where id=?", createdRole);
            }
            db.execute("delete from platform.role_menu_node where role_id=?", otherRole);
            db.execute(
                    "delete from iam.role_permission where role_id=? and permission_code='store:profile:view'",
                    otherRole);
        }
    }

    @Test
    void superAdminCanAssignAndRevokePlatformOperator() throws Exception {
        seed("password");
        other =
                db.fetchSingle(
                                "insert into iam.account(username,nickname,status) values(?,?,'active') returning id",
                                name + "operator",
                                name + "operator")
                        .get(0, UUID.class);
        var target =
                db.fetchSingle(
                                "insert into iam.membership(account_id,organization_id) values(?,?) returning id",
                                other,
                                adminOrg)
                        .get(0, UUID.class);
        login(pass);
        var identity =
                db.fetchSingle(
                                "select id from iam.membership where account_id=? and organization_id=?",
                                account,
                                adminOrg)
                        .get(0, UUID.class);
        var admin =
                db.fetchSingle("select id from iam.role where code='SUPER_ADMIN'")
                        .get(0, UUID.class);
        var operator =
                db.fetchSingle("select id from iam.role where code='PLATFORM_OPERATOR'")
                        .get(0, UUID.class);
        context =
                http("PUT", "/me/identity", Map.of("identityId", identity, "roleId", admin), 200)
                        .path("contextVersion")
                        .asString();
        String path = "/admin/memberships/" + target + "/roles";
        var original = http("GET", path, null, 200);
        assertThat(original.path("roleIds").isEmpty()).isTrue();
        var granted =
                http(
                        "PUT",
                        path,
                        Map.of(
                                "version",
                                original.path("version").asLong(),
                                "confirmed",
                                true,
                                "roleIds",
                                List.of(operator)),
                        200);
        assertThat(granted.at("/roleIds/0").asString()).isEqualTo(operator.toString());
        var bindings = "/admin/role-bindings?roleId=" + operator;
        assertThat(http("GET", bindings, null, 200).toString()).contains(other.toString());
        assertThat(http("GET", "/admin/role-bindings?roleId=" + admin, null, 200).toString())
                .contains(account.toString())
                .doesNotContain(other.toString());
        var revoked =
                http(
                        "PUT",
                        path,
                        Map.of(
                                "version",
                                granted.path("version").asLong(),
                                "confirmed",
                                true,
                                "roleIds",
                                List.of()),
                        200);
        assertThat(revoked.path("roleIds").isEmpty()).isTrue();
        assertThat(http("GET", bindings, null, 200).toString()).doesNotContain(other.toString());
    }

    @Test
    void rejectRepackagedCredentialsAndMixedProtocolFields() throws Exception {
        begin("login");
        var fields = Map.of("scene", "login", "username", name, "password", pass);
        var encrypted = new HashMap<>(encrypt("login", fields));
        var original = signing;
        prepare();
        http("POST", "/auth/login", encrypted, 403);
        signing = original;
        var mixed = new HashMap<>(encrypt("login", fields));
        mixed.put("payload", "old-structure");
        http("POST", "/auth/login", mixed, 400);
        var stale = encrypt("login", fields);
        stamp();
        http("POST", "/auth/login", stale, 400);
    }
}
