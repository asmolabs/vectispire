package com.asmolabs.vectispire.core.issues;

import com.asmolabs.vectispire.common.domain.exports.ExportableIssue;
import com.asmolabs.vectispire.common.domain.paging.Batches;
import com.asmolabs.vectispire.core.issues.persistence.TriageRuleEntity;
import com.asmolabs.vectispire.core.issues.persistence.TriageRuleRepository;
import com.asmolabs.vectispire.core.issues.persistence.queries.IssueFilters;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * The backlog as the export formats read it — SARIF, OpenVEX, CSAF, the CSV and the posture report.
 *
 * <p><b>With the standing rule an issue carries, named with its approver</b> (decision 0050 §4). A ruled issue
 * has no decider: nobody looked at it. SARIF's suppression then writes "settled by standing rule 42, approved by
 * … on …" where it writes "decided by" for a person's decision; VEX and CSAF read the rule's status and
 * justification unchanged, as any settled issue's, and invent nothing.
 */
@Service
public class ExportableIssues {

    /** Rules per lookup: far under every engine's bind-parameter ceiling. */
    private static final int RULE_BATCH = 1_000;

    private final IssueCatalog catalog;
    private final TriageRuleRepository rules;

    public ExportableIssues(IssueCatalog catalog, TriageRuleRepository rules) {
        this.catalog = catalog;
        this.rules = rules;
    }

    /** The first {@code max} issues the criteria select, in the repository's order, as the exports read them. */
    @Transactional(readOnly = true)
    public List<ExportableIssue> exportable(IssueFilters filters, int max) {
        List<IssueView> views = catalog.issues(filters, max);
        List<Long> ruleIds = views.stream().map(IssueView::triageRuleId).filter(Objects::nonNull).distinct().toList();
        Map<Long, ExportableIssue.SettledByRule> settled = new HashMap<>();
        for (List<Long> batch : Batches.of(ruleIds, RULE_BATCH)) {
            for (TriageRuleEntity rule : rules.findAllById(batch)) {
                settled.put(rule.getId(),
                        new ExportableIssue.SettledByRule(rule.getId(), rule.getApprovedBy(), rule.getApprovedAt()));
            }
        }
        return views.stream()
                .map(view -> IssueViews.forExport(view,
                        view.triageRuleId() == null ? null : settled.get(view.triageRuleId())))
                .toList();
    }
}
