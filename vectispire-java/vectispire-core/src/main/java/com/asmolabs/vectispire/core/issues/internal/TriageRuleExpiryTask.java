package com.asmolabs.vectispire.core.issues.internal;

import com.asmolabs.vectispire.core.issues.TriageRuleService;
import com.asmolabs.vectispire.core.maintenance.MaintenanceTask;
import java.util.List;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;

/**
 * The standing triage rules whose review date came, marked lapsed (decision 0050 §6).
 *
 * <p><b>The class of defect {@code expireStale} once had</b>: a review date stored, shown, exported — and acted on
 * by nothing, because the method that honoured it was called only by its own tests. A rule past its date already
 * applies to nothing (the sync reads the date); this is what says so on the rule, in the audit trail and on the
 * screen, and it runs in the same turn as the expiry that brings the rule's issues back under review.
 */
@Component
@Order(MaintenanceTask.Sequence.TRIAGE_RULE_LAPSE)
public class TriageRuleExpiryTask implements MaintenanceTask {

    private static final Logger log = LoggerFactory.getLogger(TriageRuleExpiryTask.class);

    private final TriageRuleService rules;

    public TriageRuleExpiryTask(TriageRuleService rules) {
        this.rules = rules;
    }

    @Override
    public Cadence cadence() {
        return Cadence.HOURLY;
    }

    @Override
    public void run() {
        List<Long> lapsed = rules.lapseDue();
        if (!lapsed.isEmpty()) {
            log.info("Maintenance: {} standing triage rule(s) lapsed: {}.", lapsed.size(), lapsed);
        }
    }
}
