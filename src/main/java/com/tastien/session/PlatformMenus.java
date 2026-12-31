package com.tastien.session;

import static com.tastien.session.Access.require;
import static com.tastien.web.ApiError.*;

import com.tastien.iam.Me;
import java.util.*;
import org.jspecify.annotations.Nullable;
import org.springframework.stereotype.Service;

@Service
final class PlatformMenus {
    record Component(String key, String name, String permission) {}

    private record Manifest(List<Component> components, Set<String> icons) {}

    private static final Manifest MANIFEST = readManifest();
    private static final List<Component> CATALOG = MANIFEST.components();

    private static Manifest readManifest() {
        try (var input = PlatformMenus.class.getResourceAsStream("/platform-catalog.json")) {
            return tools.jackson.databind.json.JsonMapper.builder()
                    .build()
                    .readValue(
                            Objects.requireNonNull(input, "Missing deployed page catalog"),
                            Manifest.class);
        } catch (java.io.IOException error) {
            throw new IllegalStateException("Cannot read deployed page catalog", error);
        }
    }

    private static final Set<String> RESERVED =
            Set.of(
                    "/",
                    "/login",
                    "/identity",
                    "/account/security",
                    "/401",
                    "/403",
                    "/404",
                    "/500",
                    "/api",
                    "/assets",
                    "/brand",
                    "/actuator");

    record Node(
            UUID id,
            @Nullable UUID parentId,
            String kind,
            String name,
            @Nullable String icon,
            int sortOrder,
            boolean visible,
            boolean enabled,
            @Nullable String routeName,
            @Nullable String path,
            @Nullable String componentKey) {}

    List<Component> components() {
        return CATALOG;
    }

    List<Me.Menu> resolveRole(List<Node> nodes) {
        var grouped = new HashMap<UUID, List<Node>>();
        for (var node : nodes)
            grouped.computeIfAbsent(node.parentId(), _ -> new ArrayList<>()).add(node);
        return tree(null, grouped);
    }

    private List<Me.Menu> tree(UUID parent, Map<UUID, List<Node>> grouped) {
        var result = new ArrayList<Me.Menu>();
        for (var node : grouped.getOrDefault(parent, List.of())) {
            if (!node.enabled()) continue;
            var children = tree(node.id(), grouped);
            boolean available =
                    node.kind().equals("group")
                            ? !children.isEmpty()
                            : CATALOG.stream().anyMatch(c -> c.key().equals(node.componentKey()));
            if (available)
                result.add(
                        new Me.Menu(
                                node.id(),
                                node.name(),
                                node.path(),
                                node.componentKey(),
                                node.icon(),
                                node.sortOrder(),
                                node.visible(),
                                children,
                                node.routeName()));
        }
        return result;
    }

    static void validateIcon(@Nullable String icon) {
        require(icon == null || MANIFEST.icons().contains(icon), VALIDATION_FAILED);
    }

    static void validate(List<Node> nodes) {
        require(nodes != null && nodes.size() <= 300, VALIDATION_FAILED);
        var byId = new HashMap<UUID, Node>();
        var paths = new HashSet<String>();
        var names = new HashSet<String>();
        for (var node : nodes) {
            require(
                    node != null
                            && node.id() != null
                            && byId.putIfAbsent(node.id(), node) == null
                            && node.name() != null
                            && !node.name().isBlank()
                            && node.name().length() <= 64
                            && (node.icon() == null || MANIFEST.icons().contains(node.icon())),
                    VALIDATION_FAILED);
            if ("group".equals(node.kind())) {
                require(
                        node.routeName() == null
                                && node.path() == null
                                && node.componentKey() == null,
                        VALIDATION_FAILED);
            } else {
                require(
                        "page".equals(node.kind())
                                && node.routeName() != null
                                && node.routeName().matches("[a-z][a-z0-9-]{0,63}")
                                && names.add(node.routeName())
                                && node.path() != null
                                && node.path().length() <= 240
                                && node.path().matches("(/[a-z0-9]+(?:-[a-z0-9]+)*)+")
                                && RESERVED.stream()
                                        .noneMatch(p ->
                                                node.path().equals(p)
                                                        || node.path().startsWith(p + "/"))
                                && paths.add(node.path())
                                && CATALOG.stream()
                                        .anyMatch(c -> c.key().equals(node.componentKey())),
                        VALIDATION_FAILED);
            }
        }
        for (var node : nodes) {
            var ancestors = new HashSet<UUID>();
            UUID parent = node.parentId();
            while (parent != null) {
                var group = byId.get(parent);
                require(
                        group != null && "group".equals(group.kind()) && ancestors.add(parent),
                        VALIDATION_FAILED);
                parent = group.parentId();
            }
        }
    }
}
