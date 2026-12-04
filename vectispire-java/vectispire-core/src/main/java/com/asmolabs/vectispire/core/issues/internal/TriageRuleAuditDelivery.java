package com.asmolabs.vectispire.core.issues.internal;

import com.asmolabs.vectispire.common.domain.audit.AuditOperation;
import com.asmolabs.vectispire.core.audit.AuditLogService;
import com.asmolabs.vectispire.core.outbox.OutboxHandler;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.UUID;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Component;

/**
 * Writes the audit entry of a standing triage rule's application, from the outbox — the message the sync
 * queued in the scan's transaction (decision 0050 §4, decision 0033).
 *
 * <p><b>Why not written by the sync itself.</b> The sync runs inside the scan's transaction, which may hold its
 * rows for the whole ingestion; an audit entry written there would take the audit chain's lock (V66) for as long
 * and make every other entry of every instance wait. Written after the commit by the sync instead, a stop in
 * between would lose it for good. Queued with the scan, it commits with the issues it describes and is written
 * here in the entry's usual short transaction — as {@code AgentResultAuditDelivery} writes an agent's result.
 *
 * <p><b>One entry per scan and rule</b>, with the count, like a bulk triage's single entry: the audit log is never
 * purged, and one entry per issue would bury it. Each issue records its own transition in its triage history.
 * No actor: nobody looked at those issues. <b>At least once</b>: a delivery recorded twice carries the same
 * delivery id, which tells a duplicate from a second application.
 */
@Component
public class TriageRuleAuditDelivery implements OutboxHandler {

    /** The outbox {@code message_type}. Stored on every row: it must not move. */
    public static final String TYPE = "triage_rule_audit";

    /** What is queued: the rule, and the sentence the sync wrote when it applied it. */
    public record Queued(long ruleId, String description) {}

    /**
     * Looked up at delivery, as {@code AgentResultAuditDelivery} looks up its own: the audit log is built with its
     * listeners, the SIEM export among them reaches the outbox, and the outbox is built with every handler.
     */
    private final ObjectProvider<AuditLogService> audit;
    private final ObjectMapper json;

    public TriageRuleAuditDelivery(ObjectProvider<AuditLogService> audit, ObjectMapper json) {
        this.audit = audit;
        this.json = json;
    }

    @Override
    public String type() {
        return TYPE;
    }

    /** Throws when the entry cannot be written, so the relay retries it rather than marking it sent. */
    @Override
    public void deliver(UUID messageId, String payload) {
        Queued queued;
        try {
            queued = json.readValue(payload, Queued.class);
        } catch (JsonProcessingException unreadable) {
            throw new IllegalStateException("Triage rule audit " + messageId + " has an unreadable payload", unreadable);
        }
        audit.getObject().append(AuditLogService.Record.of(
                AuditOperation.TRIAGE_RULE_APPLIED,
                String.valueOf(queued.ruleId()),
                queued.description() + " Delivery " + messageId + ".",
                null));
    }
}
