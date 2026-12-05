package authzcheck;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;

import javax.swing.*;
import javax.swing.table.DefaultTableModel;
import java.awt.*;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * authzcheck for Burp Suite (Montoya API).
 *
 * Workflow: browse the target API as user A so the requests pass through Burp.
 * Paste user B's session header (and optionally a private marker only A should
 * see) in the authzcheck tab. Right-click any request captured as A and choose
 * "authzcheck: test cross-user access". The extension replays that exact request
 * with B's session and with no session, compares each response with A's, and
 * records a finding when B or anonymous gets a 2xx response that matches A's
 * (high body similarity) or contains the private marker.
 *
 * Same oracle as the authzcheck CLI; see https://github.com/itsashutoshpsingh/authzcheck
 */
public class AuthzcheckExtension implements BurpExtension {
    private MontoyaApi api;
    private final JTextField attackerHeader = new JTextField(60);
    private final JTextField markerField = new JTextField(40);
    private final DefaultTableModel findings = new DefaultTableModel(
            new Object[]{"Endpoint", "Attacker", "A status", "Attacker status", "Similarity", "Verdict"}, 0);
    private static final double SIM_THRESHOLD = 0.6;

    @Override
    public void initialize(MontoyaApi api) {
        this.api = api;
        api.extension().setName("authzcheck");
        api.userInterface().registerContextMenuItemsProvider(new Menu());
        api.userInterface().registerSuiteTab("authzcheck", buildTab());
        api.logging().logToOutput("authzcheck loaded. Paste user B's session header, then "
                + "right-click a request to test cross-user access.");
    }

    private Component buildTab() {
        JPanel root = new JPanel(new BorderLayout(8, 8));
        JPanel top = new JPanel(new GridBagLayout());
        GridBagConstraints c = new GridBagConstraints();
        c.insets = new Insets(4, 4, 4, 4);
        c.anchor = GridBagConstraints.WEST;
        c.gridx = 0; c.gridy = 0;
        top.add(new JLabel("User B session header (e.g. 'Authorization: Bearer <B token>'):"), c);
        c.gridx = 1; top.add(attackerHeader, c);
        c.gridx = 0; c.gridy = 1;
        top.add(new JLabel("Private marker (a value only user A should see, optional):"), c);
        c.gridx = 1; top.add(markerField, c);
        root.add(top, BorderLayout.NORTH);
        root.add(new JScrollPane(new JTable(findings)), BorderLayout.CENTER);
        return root;
    }

    private class Menu implements ContextMenuItemsProvider {
        @Override
        public List<Component> provideMenuItems(ContextMenuEvent event) {
            if (event.messageEditorRequestResponse().isEmpty()
                    && event.selectedRequestResponses().isEmpty()) {
                return null;
            }
            JMenuItem item = new JMenuItem("authzcheck: test cross-user access");
            item.addActionListener(e -> {
                List<HttpRequest> reqs = new ArrayList<>();
                event.messageEditorRequestResponse().ifPresent(m -> reqs.add(m.requestResponse().request()));
                event.selectedRequestResponses().forEach(r -> reqs.add(r.request()));
                new Thread(() -> reqs.forEach(this::test)).start();
            });
            return List.of(item);
        }

        private void test(HttpRequest ownerReq) {
            HttpResponse owner = api.http().sendRequest(ownerReq).response();
            if (owner == null || owner.statusCode() < 200 || owner.statusCode() >= 300) {
                return; // A cannot access it; nothing to compare
            }
            replayAs(ownerReq, owner, "B", attackerHeader.getText().trim());
            replayAs(ownerReq, owner, "anon", null);
        }

        private void replayAs(HttpRequest ownerReq, HttpResponse owner, String who, String header) {
            HttpRequest attack = stripAuth(ownerReq);
            if (header != null && !header.isEmpty()) {
                int colon = header.indexOf(':');
                if (colon > 0) {
                    attack = attack.withUpdatedHeader(header.substring(0, colon).trim(),
                            header.substring(colon + 1).trim());
                }
            }
            HttpResponse resp = api.http().sendRequest(attack).response();
            if (resp == null) return;
            boolean ok = resp.statusCode() >= 200 && resp.statusCode() < 300;
            String marker = markerField.getText().trim();
            boolean hasMarker = !marker.isEmpty() && resp.bodyToString().contains(marker);
            double sim = similarity(owner.bodyToString(), resp.bodyToString());
            if (ok && (sim >= SIM_THRESHOLD || hasMarker)) {
                String verdict = who.equals("anon")
                        ? "BROKEN AUTH: no session reads A's object"
                        : "BOLA/IDOR: user B reads A's object";
                if (hasMarker) verdict += " (marker leaked)";
                final String verdictRow = verdict;
                final int ownerStatus = owner.statusCode();
                final int attackerStatus = resp.statusCode();
                final double simRow = sim;
                SwingUtilities.invokeLater(() -> findings.addRow(new Object[]{
                        ownerReq.method() + " " + ownerReq.path(), who, ownerStatus,
                        attackerStatus, String.format("%.0f%%", simRow * 100), verdictRow}));
                api.logging().logToOutput("authzcheck FINDING " + verdict + " -> "
                        + ownerReq.method() + " " + ownerReq.path());
            }
        }

        private HttpRequest stripAuth(HttpRequest r) {
            HttpRequest out = r;
            for (String h : new String[]{"Authorization", "Cookie", "X-Auth-Token", "Api-Key"}) {
                if (out.hasHeader(h)) out = out.withRemovedHeader(h);
            }
            return out;
        }
    }

    /** Token Jaccard over the two response bodies (0..1). */
    static double similarity(String a, String b) {
        Set<String> sa = tokens(a), sb = tokens(b);
        if (sa.isEmpty() && sb.isEmpty()) return 1.0;
        if (sa.isEmpty() || sb.isEmpty()) return 0.0;
        Set<String> inter = new HashSet<>(sa); inter.retainAll(sb);
        Set<String> union = new HashSet<>(sa); union.addAll(sb);
        return (double) inter.size() / union.size();
    }

    private static Set<String> tokens(String s) {
        Set<String> out = new HashSet<>();
        if (s == null) return out;
        for (String t : s.split("[^A-Za-z0-9_@.:/-]+")) {
            if (!t.isEmpty()) out.add(t);
        }
        return out;
    }
}
