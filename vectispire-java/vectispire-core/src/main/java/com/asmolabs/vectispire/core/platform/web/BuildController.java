package com.asmolabs.vectispire.core.platform.web;

import com.asmolabs.vectispire.core.access.web.security.RequiresAccount;
import com.asmolabs.vectispire.core.settings.ProductVersion;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Which build this installation runs, for the footer every screen shows.
 *
 * <p><b>Signed in, not anonymous.</b> {@code /api/v1/auth/methods} already serves the sign-in page its
 * brand name, and the version would have been one field more there. It is not put there: the exact
 * version and commit tell somebody who has not signed in which published defects this server still
 * carries, and the sign-in page has no use for them. Any account may read it — an auditor or a developer reporting a defect needs it as much as an
 * administrator does.
 */
@RestController
@RequestMapping("/api/v1/build")
public class BuildController {

    private final ProductVersion productVersion;

    public BuildController(ProductVersion productVersion) {
        this.productVersion = productVersion;
    }

    /**
     * @param version the version this installation states about itself, or {@code null}
     * @param commit the full commit it was built from, or {@code null} when the build could not tell
     */
    public record BuildIdentity(String version, String commit) {}

    @GetMapping
    @RequiresAccount
    public BuildIdentity identity() {
        return new BuildIdentity(productVersion.get(), productVersion.commit());
    }
}
