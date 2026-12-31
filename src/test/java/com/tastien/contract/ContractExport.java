package com.tastien.contract;

import java.util.List;
import java.util.Set;
import tools.jackson.databind.cfg.JsonNodeFeature;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/** Enrich Springdoc's output with wire semantics that MVC signatures cannot express. */
final class ContractExport {
    private static final JsonMapper JSON =
            JsonMapper.builder().enable(JsonNodeFeature.WRITE_PROPERTIES_SORTED).build();

    private ContractExport() {}

    static String normalize(String generated) {
        ObjectNode api = JSON.readTree(generated).asObject();
        api.remove("servers");
        api.putObject("info").put("title", "塔斯汀一体化运营平台").put("version", "10.0.0");

        var components = api.get("components").asObject();
        var schemas = components.get("schemas").asObject();
        customizeRecords(schemas);
        customizeSession(schemas);
        configureSecurity(components);
        addErrorResponse(components, schemas);
        for (var path : api.get("paths").properties()) {
            path.getValue()
                    .properties()
                    .forEach(entry -> {
                        if (entry.getValue().has("operationId")) {
                            var op = entry.getValue().asObject();
                            customizeOperation(entry.getKey(), op);
                            if (path.getKey().startsWith("/api/v1/admin/")
                                    || "selectIdentity".equals(op.get("operationId").asString())) {
                                op.withArray("parameters")
                                        .addObject()
                                        .put("name", "X-Context-Version")
                                        .put("in", "header")
                                        .put("required", true)
                                        .putObject("schema")
                                        .put("type", "integer")
                                        .put("format", "int64");
                            }
                        }
                    });
        }
        return JSON.writerWithDefaultPrettyPrinter().writeValueAsString(api).replace("\r\n", "\n")
                + "\n";
    }

    private static void customizeRecords(ObjectNode schemas) {
        schemas.properties()
                .forEach(entry -> {
                    String name = entry.getKey();
                    var schema = entry.getValue().asObject();
                    // Response records serialize every property, including explicit nulls.
                    // Request fields keep Springdoc's validation-derived required list.
                    if (schema.has("properties") && !name.endsWith("Request")) {
                        var required = schema.putArray("required");
                        schema.get("properties").propertyNames().stream()
                                .filter(field ->
                                        !name.startsWith("ApiResponse") || !field.equals("errors"))
                                .sorted()
                                .forEach(required::add);
                    }
                    if (name.startsWith("ApiResponse")) {
                        schema.at("/properties/code").asObject().put("const", 0);
                        schema.at("/properties/traceId").asObject().put("minLength", 1);
                    }
                });
    }

    private static void customizeSession(ObjectNode schemas) {
        for (var entry :
                List.of(
                        "Account.avatar",
                        "Account.phoneMask",
                        "Summary.phoneMask",
                        "Login.accessToken",
                        "Login.refreshToken",
                        "Login.expiresIn",
                        "Login.refreshExpiresIn",
                        "Login.grant",
                        "Login.phoneMask",
                        "Login.authorizationId",
                        "Menu.path",
                        "Menu.component",
                        "Menu.icon",
                        "Event.accountId",
                        "Event.operatorId",
                        "Event.ip",
                        "Event.traceId",
                        "Menu.routeName",
                        "Identity.roleId",
                        "MembershipRoles.defaultRoleId",
                        "Node.parentId",
                        "Node.icon",
                        "Node.routeName",
                        "Node.path",
                        "Node.componentKey",
                        "Organization.parentId",
                        "Organization.icon",
                        "Position.suggestedRoleId",
                        "MemberPost.defaultRoleId",
                        "MemberPost.phoneMask",
                        "ChangePost.membershipId",
                        "OrganizationEditRequest.parentId",
                        "Membership.validUntil",
                        "Membership.revokedAt",
                        "Relation.validUntil",
                        "Employee.accountId",
                        "Role.orgId",
                        "Role.description",
                        "Dictionary.description",
                        "Store.address",
                        "Device.deviceName",
                        "StaffRequestView.reviewerId",
                        "StaffRequestView.accountId",
                        "OperationEvent.actorId",
                        "OperationEvent.membershipId",
                        "OperationEvent.orgId",
                        "OperationEvent.relatedOrgId",
                        "OperationEvent.reasonCode",
                        "OperationEvent.beforeData",
                        "OperationEvent.afterData",
                        "OperationEvent.traceId",
                        "LogPageEvent.nextCursor",
                        "LogPageOperationEvent.nextCursor")) {
            var node = schemas.at("/" + entry.replace(".", "/properties/")).asObject();
            if (node.get("type").isString()) {
                String type = node.get("type").asString();
                node.putArray("type").add(type).add("null");
            }
        }
        var staff = schemas.at("/StaffResult/properties").asObject();
        var grant = staff.remove("authorization");
        var authorization = staff.putObject("authorization").putArray("anyOf");
        authorization.add(grant);
        authorization.addObject().put("type", "null");
        var login = schemas.at("/Login/properties").asObject();
        var me = login.remove("me");
        var choices = login.putObject("me").putArray("anyOf");
        choices.add(me);
        choices.addObject().put("type", "null");
        var profile = schemas.at("/Profile/properties").asObject();
        var identity = profile.remove("identity");
        var variants = profile.putObject("identity").putArray("anyOf");
        variants.add(identity);
        variants.addObject().put("type", "null");
        for (var entry : schemas.properties()) {
            if (!entry.getKey().endsWith("Request")) continue;
            var properties = entry.getValue().path("properties");
            for (var field : List.of("password", "code", "refreshToken", "grant")) {
                if (properties.has(field))
                    properties.get(field).asObject().put("format", "jwe").put("writeOnly", true);
            }
        }
    }

    private static void configureSecurity(ObjectNode components) {
        var schemes = components.withObject("securitySchemes");
        schemes.putObject("bearer").put("type", "http").put("scheme", "bearer");
        schemes.putObject("app")
                .put("description", "原生端固定值 1，不携带 Cookie、Origin 或 Sec-Fetch-Site")
                .put("type", "apiKey")
                .put("in", "header")
                .put("name", "X-App");
        for (var name : List.of("X-Signature", "X-Timestamp", "X-Nonce"))
            schemes.putObject(name).put("type", "apiKey").put("in", "header").put("name", name);
        schemes.putObject("registration")
                .put("type", "apiKey")
                .put("in", "header")
                .put("name", "X-App-Registration");
        schemes.putObject("session")
                .put("type", "apiKey")
                .put("in", "cookie")
                .put("name", "__Host-SESSION")
                .put("description", "本地 HTTP 使用 SESSION。");
    }

    private static void addErrorResponse(ObjectNode components, ObjectNode schemas) {
        // Reuse the generated envelope so new common fields automatically propagate.
        var error =
                schemas.propertyStream()
                        .filter(e -> e.getKey().startsWith("ApiResponse"))
                        .findFirst()
                        .orElseThrow()
                        .getValue()
                        .asObject()
                        .deepCopy();
        var errorFields = error.get("properties").asObject();
        errorFields.putObject("code").put("type", "integer").put("minimum", 1);
        var errorData = errorFields.putObject("data").putArray("anyOf");
        errorData.addObject().put("type", "null");
        errorData.addObject().put("$ref", "#/components/schemas/Challenge");
        errorFields.get("errors").asObject().put("minItems", 1);
        schemas.propertyStream()
                .filter(entry -> entry.getKey().startsWith("ApiResponse"))
                .forEach(entry -> entry.getValue().get("properties").asObject().remove("errors"));
        components
                .withObject("responses")
                .putObject("Error")
                .put("description", "业务或请求失败")
                .putObject("content")
                .putObject("application/json")
                .set("schema", error);
    }

    private static void customizeOperation(String method, ObjectNode operation) {
        var id = operation.get("operationId").asString();
        if (!Set.of("bootstrap", "appBootstrap").contains(id)) {
            var alternatives = operation.putArray("security");
            var web = alternatives.addObject();
            var mobile = alternatives.addObject();
            mobile.putArray("app");
            for (var name : List.of("X-Signature", "X-Timestamp", "X-Nonce")) {
                web.putArray(name);
                mobile.putArray(name);
            }
            web.putArray("session");
            if (Set.of(
                            "createCaptcha",
                            "login",
                            "sendSms",
                            "refreshToken",
                            "verifyActivation",
                            "verifyReset",
                            "verifyRecovery",
                            "setPassword")
                    .contains(id)) {
                mobile.putArray("registration");
            } else mobile.putArray("bearer");
        }
        if (id.equals("appBootstrap") || id.equals("refreshToken")) {
            var security = operation.withArray("security");
            if (id.equals("refreshToken")) security.remove(0);
            else security.addObject().putArray("app");
        }
        operation
                .get("responses")
                .asObject()
                .putObject("default")
                .put("$ref", "#/components/responses/Error");
    }
}
