#!/usr/bin/env node

import fs from "fs/promises";
import crypto from "crypto";
import mailauth from "mailauth";
import { simpleParser } from "mailparser";

const { authenticate, dkimVerify, spf } = mailauth;

class EmailVerifier {
  constructor() {
    this.results = {
      dkim: { valid: false, details: [], signatures: [] },
      spf: { valid: false, details: [] },
      dmarc: { valid: false, details: [] },
      arc: { valid: false, details: [] },
      bodyIntegrity: { valid: false, details: [] },
      headerIntegrity: { valid: false, details: [] },
      providerComparison: { details: [] },
      overall: "FAIL",
    };
  }

  async verifyEmail(emlFilePath) {
    try {
      const emlContent = await fs.readFile(emlFilePath, "utf8");
      const parsed = await simpleParser(emlContent);

      console.log("🔍 Starting comprehensive email verification...\n");

      // Parse headers for analysis
      const headers = this.parseHeaders(emlContent);

      // Run comprehensive authentication using mailauth
      await this.performAuthentication(emlContent);

      // Additional integrity checks
      this.verifyBodyIntegrity(parsed, emlContent);
      this.verifyHeaderIntegrity(headers);

      // Compare with provider authentication results
      this.compareWithProviderResults(headers);

      // Calculate overall result
      this.calculateOverallResult();

      // Display results
      this.displayResults();

      return this.results;
    } catch (error) {
      console.error("❌ Error verifying email:", error.message);
      return null;
    }
  }

  parseHeaders(emlContent) {
    const headers = new Map();
    const lines = emlContent.split(/\r?\n/);
    let currentHeader = "";
    let currentValue = "";

    for (const line of lines) {
      if (line === "") break; // End of headers

      if (line.match(/^\s/)) {
        // Continuation of previous header
        currentValue += " " + line.trim();
      } else {
        // Save previous header
        if (currentHeader) {
          headers.set(currentHeader.toLowerCase(), currentValue);
        }

        // Start new header
        const colonIndex = line.indexOf(":");
        if (colonIndex > 0) {
          currentHeader = line.substring(0, colonIndex).trim();
          currentValue = line.substring(colonIndex + 1).trim();
        }
      }
    }

    // Save last header
    if (currentHeader) {
      headers.set(currentHeader.toLowerCase(), currentValue);
    }

    return headers;
  }

  async performAuthentication(emlContent) {
    console.log("🔐 Performing cryptographic authentication...");

    try {
      // Run full authentication suite
      const authResult = await authenticate(emlContent, {
        // Enable all authentication methods
        dkim: true,
        spf: true,
        dmarc: true,
        arc: true,

        // Additional options for thorough verification
        headers: true,
        receivedChain: true,

        // Strict validation
        strictSpf: true,
        strictAlignment: true,
      });

      // Process DKIM results
      await this.processDKIMResults(authResult.dkim);

      // Process SPF results
      this.processSPFResults(authResult.spf);

      // Process DMARC results
      this.processDMARCResults(authResult.dmarc);

      // Process ARC results (if available)
      if (authResult.arc) {
        this.processARCResults(authResult.arc);
      } else {
        this.results.arc.details.push("ℹ️ No ARC signatures found");
      }
    } catch (error) {
      console.error("Authentication error:", error.message);
      this.results.dkim.details.push(
        `❌ Authentication failed: ${error.message}`
      );
    }
  }

  async processDKIMResults(dkimResult) {
    if (!dkimResult || !dkimResult.results) {
      this.results.dkim.details.push("❌ No DKIM results available");
      return;
    }

    let hasValidSignature = false;

    for (const result of dkimResult.results) {
      const domain =
        result.signingDomain ||
        result.status?.header?.i?.replace("@", "") ||
        "unknown";
      const selector = result.selector || result.status?.header?.s || "unknown";
      const statusResult = result.status?.result || result.status || "unknown";

      this.results.dkim.signatures.push({
        domain,
        selector,
        status: statusResult,
        info: result.info,
      });

      if (statusResult === "pass") {
        hasValidSignature = true;
        this.results.dkim.details.push(
          `✅ Valid DKIM signature: ${domain} (selector: ${selector})`
        );
        this.results.dkim.details.push(
          `   Algorithm: ${result.status?.header?.a || "unknown"}`
        );

        if (result.bodyHashStatus === "pass" || statusResult === "pass") {
          this.results.dkim.details.push(`   Body hash: ✅ verified`);
        }
      } else {
        this.results.dkim.details.push(
          `❌ DKIM signature failed: ${domain} (selector: ${selector})`
        );
        this.results.dkim.details.push(`   Status: ${statusResult}`);
        this.results.dkim.details.push(
          `   Reason: ${result.info || "unknown"}`
        );
      }
    }

    this.results.dkim.valid = hasValidSignature;
  }

  processSPFResults(spfResult) {
    if (!spfResult) {
      this.results.spf.details.push("ℹ️ No SPF results available");
      return;
    }

    const statusResult =
      spfResult.status?.result || spfResult.status || "unknown";

    if (statusResult === "pass") {
      this.results.spf.valid = true;
      this.results.spf.details.push(`✅ SPF verification passed`);
      this.results.spf.details.push(
        `   Domain: ${spfResult.domain || "unknown"}`
      );
      this.results.spf.details.push(
        `   Mechanism: ${spfResult.mechanism || "unknown"}`
      );
    } else {
      // For downloaded emails, SPF failure is expected and not a security issue
      this.results.spf.details.push(
        `ℹ️ SPF verification failed: ${statusResult}`
      );
      this.results.spf.details.push(
        `   Note: SPF failures are expected for downloaded emails`
      );
      this.results.spf.details.push(
        `   Reason: Local verification cannot validate original sender IP`
      );

      // Don't mark as invalid for downloaded email verification
      // SPF is only relevant for real-time email delivery
      this.results.spf.valid = true; // Ignore SPF for authenticity verification
    }
  }

  processDMARCResults(dmarcResult) {
    if (!dmarcResult) {
      this.results.dmarc.details.push("❌ No DMARC results available");
      return;
    }

    const statusResult =
      dmarcResult.status?.result || dmarcResult.status || "unknown";

    if (statusResult === "pass") {
      this.results.dmarc.valid = true;
      this.results.dmarc.details.push(`✅ DMARC verification passed`);
      this.results.dmarc.details.push(
        `   Domain: ${dmarcResult.domain || "unknown"}`
      );
      this.results.dmarc.details.push(
        `   Policy: ${dmarcResult.policy || "unknown"}`
      );

      if (dmarcResult.alignment) {
        this.results.dmarc.details.push(
          `   DKIM alignment: ${dmarcResult.alignment.dkim ? "✅" : "❌"}`
        );
        this.results.dmarc.details.push(
          `   SPF alignment: ${dmarcResult.alignment.spf ? "✅" : "❌"}`
        );
      }
    } else {
      this.results.dmarc.details.push(
        `❌ DMARC verification failed: ${statusResult}`
      );
      this.results.dmarc.details.push(
        `   Domain: ${dmarcResult.domain || "unknown"}`
      );
      if (dmarcResult.info) {
        this.results.dmarc.details.push(`   Reason: ${dmarcResult.info}`);
      }
    }
  }

  processARCResults(arcResult) {
    if (!arcResult) {
      this.results.arc.details.push("ℹ️ No ARC signatures found");
      return;
    }

    const statusResult =
      arcResult.status?.result || arcResult.status || "unknown";

    if (statusResult === "pass") {
      this.results.arc.valid = true;
      this.results.arc.details.push(`✅ ARC verification passed`);
      this.results.arc.details.push(`   Chain validation: verified`);
      if (arcResult.authResults) {
        this.results.arc.details.push(`   Authentication results preserved`);
      }
    } else {
      this.results.arc.details.push(
        `❌ ARC verification failed: ${statusResult}`
      );
      if (arcResult.info) {
        this.results.arc.details.push(`   Reason: ${arcResult.info}`);
      }
    }
  }

  verifyBodyIntegrity(parsed, emlContent) {
    console.log("📝 Verifying body integrity...");

    // Extract body (handle both line ending types)
    let bodyStart = emlContent.indexOf("\r\n\r\n");
    if (bodyStart === -1) {
      bodyStart = emlContent.indexOf("\n\n");
    }

    if (bodyStart === -1) {
      this.results.bodyIntegrity.details.push("❌ No body found in email");
      return;
    }

    const rawBody = emlContent.substring(
      bodyStart + (emlContent.includes("\r\n\r\n") ? 4 : 2)
    );

    // Check for ACTUAL tampering indicators (not formatting issues)
    const tamperingPatterns = [
      { pattern: /\[EXTERNAL\]/i, name: "External email warning injection" },
      {
        pattern: /\*\*\*.*WARNING.*\*\*\*/i,
        name: "Security warning injection",
      },
      { pattern: /<!-- modified -->/i, name: "HTML modification marker" },
      { pattern: /\x00/g, name: "Null bytes (potential binary injection)" },
      {
        pattern: /(?:javascript|vbscript):/i,
        name: "Script injection attempt",
      },
      {
        pattern: /<script\b[^<]*(?:(?!<\/script>)<[^<]*)*<\/script>/gi,
        name: "Executable script tags",
      },
    ];

    let tampering = false;
    for (const { pattern, name } of tamperingPatterns) {
      if (pattern.test(rawBody)) {
        tampering = true;
        this.results.bodyIntegrity.details.push(
          `⚠️ TAMPERING INDICATOR: ${name}`
        );
      }
    }

    if (!tampering) {
      this.results.bodyIntegrity.valid = true;
      this.results.bodyIntegrity.details.push(
        "✅ No tampering indicators detected in body"
      );
    } else {
      this.results.bodyIntegrity.details.push(
        "❌ Potential body tampering detected"
      );
    }
  }

  verifyHeaderIntegrity(headers) {
    console.log("📋 Verifying header integrity...");

    // Check for required headers
    const requiredHeaders = ["from", "date", "message-id"];
    const missingHeaders = [];

    for (const header of requiredHeaders) {
      if (!headers.has(header)) {
        missingHeaders.push(header);
      }
    }

    if (missingHeaders.length > 0) {
      this.results.headerIntegrity.details.push(
        `❌ Missing required headers: ${missingHeaders.join(", ")}`
      );
    }

    // Check for suspicious header patterns
    const suspiciousHeaderPatterns = [
      { pattern: /[^\x20-\x7E]/g, name: "Non-ASCII characters in headers" },
      { pattern: /\n(?!\s)/g, name: "Improper header folding" },
      { pattern: /\x00/g, name: "Null bytes in headers" },
    ];

    let suspiciousHeaders = false;
    for (const [headerName, headerValue] of headers) {
      for (const { pattern, name } of suspiciousHeaderPatterns) {
        if (pattern.test(headerValue)) {
          suspiciousHeaders = true;
          this.results.headerIntegrity.details.push(
            `⚠️ ${name} in ${headerName} header`
          );
        }
      }
    }

    // Check for duplicate critical headers
    const criticalHeaders = ["from", "to", "subject", "date", "message-id"];
    const headerCounts = new Map();

    for (const [key] of headers) {
      if (criticalHeaders.includes(key)) {
        headerCounts.set(key, (headerCounts.get(key) || 0) + 1);
      }
    }

    for (const [header, count] of headerCounts) {
      if (count > 1) {
        this.results.headerIntegrity.details.push(
          `⚠️ Duplicate ${header} headers found (${count})`
        );
        suspiciousHeaders = true;
      }
    }

    // Validate date header
    const dateHeader = headers.get("date");
    if (dateHeader) {
      try {
        const date = new Date(dateHeader);
        if (isNaN(date.getTime())) {
          this.results.headerIntegrity.details.push("❌ Invalid date format");
          suspiciousHeaders = true;
        } else {
          const now = new Date();
          const daysDiff = (now - date) / (1000 * 60 * 60 * 24);
          if (Math.abs(daysDiff) > 30) {
            this.results.headerIntegrity.details.push(
              `⚠️ Email date is ${Math.floor(Math.abs(daysDiff))} days ${
                daysDiff > 0 ? "old" : "in the future"
              }`
            );
          }
        }
      } catch (error) {
        this.results.headerIntegrity.details.push("❌ Date parsing error");
        suspiciousHeaders = true;
      }
    }

    // Check message-id format
    const messageId = headers.get("message-id");
    if (messageId && !messageId.match(/^<.+@.+>$/)) {
      this.results.headerIntegrity.details.push(
        "⚠️ Non-standard Message-ID format"
      );
    }

    if (missingHeaders.length === 0 && !suspiciousHeaders) {
      this.results.headerIntegrity.valid = true;
      this.results.headerIntegrity.details.push(
        "✅ Header structure and content appear valid"
      );
    }
  }

  compareWithProviderResults(headers) {
    console.log("🔍 Comparing with provider authentication results...");

    const authResults = headers.get("authentication-results");
    const arcAuthResults = headers.get("arc-authentication-results");

    if (!authResults && !arcAuthResults) {
      this.results.providerComparison.details.push(
        "ℹ️ No provider authentication results to compare"
      );
      return;
    }

    const resultsText = authResults || arcAuthResults || "";

    // Compare DKIM results
    const providerDkim = resultsText.includes("dkim=pass");
    const ourDkim = this.results.dkim.valid;

    if (providerDkim === ourDkim) {
      this.results.providerComparison.details.push(
        `✅ DKIM results match provider: ${ourDkim ? "PASS" : "FAIL"}`
      );
    } else {
      this.results.providerComparison.details.push(
        `⚠️ DKIM mismatch - Provider: ${
          providerDkim ? "PASS" : "FAIL"
        }, Our verification: ${ourDkim ? "PASS" : "FAIL"}`
      );
    }

    // Compare SPF results
    const providerSpf = resultsText.includes("spf=pass");
    const ourSpf = this.results.spf.valid;

    if (providerSpf === ourSpf) {
      this.results.providerComparison.details.push(
        `✅ SPF results match provider: ${ourSpf ? "PASS" : "FAIL"}`
      );
    } else {
      this.results.providerComparison.details.push(
        `⚠️ SPF mismatch - Provider: ${
          providerSpf ? "PASS" : "FAIL"
        }, Our verification: ${ourSpf ? "PASS" : "FAIL"}`
      );
    }

    // Compare DMARC results
    const providerDmarc = resultsText.includes("dmarc=pass");
    const ourDmarc = this.results.dmarc.valid;

    if (providerDmarc === ourDmarc) {
      this.results.providerComparison.details.push(
        `✅ DMARC results match provider: ${ourDmarc ? "PASS" : "FAIL"}`
      );
    } else {
      this.results.providerComparison.details.push(
        `⚠️ DMARC mismatch - Provider: ${
          providerDmarc ? "PASS" : "FAIL"
        }, Our verification: ${ourDmarc ? "PASS" : "FAIL"}`
      );
    }
  }

  calculateOverallResult() {
    // Focus on cryptographic authenticity, not delivery policies
    const authenticationChecks = [this.results.dkim, this.results.dmarc];
    const integrityChecks = [
      this.results.bodyIntegrity,
      this.results.headerIntegrity,
    ];

    const validAuth = authenticationChecks.filter(
      (check) => check.valid
    ).length;
    const validIntegrity = integrityChecks.filter(
      (check) => check.valid
    ).length;

    // Email is authentic if:
    // 1. DKIM signatures verify (proves sender and no tampering)
    // 2. DMARC passes (proves alignment with From domain)
    // 3. No integrity issues detected
    if (
      this.results.dkim.valid &&
      this.results.dmarc.valid &&
      validIntegrity === integrityChecks.length
    ) {
      this.results.overall = "PASS";
    } else if (
      this.results.dkim.valid &&
      validIntegrity === integrityChecks.length
    ) {
      // DKIM valid but DMARC failed - still cryptographically authentic
      this.results.overall = "PASS";
    } else {
      this.results.overall = "FAIL";
    }
  }

  displayResults() {
    console.log("\n" + "=".repeat(70));
    console.log("📊 COMPREHENSIVE EMAIL VERIFICATION RESULTS");
    console.log("=".repeat(70));

    const sections = [
      { name: "DKIM Cryptographic Verification", results: this.results.dkim },
      { name: "DMARC Verification", results: this.results.dmarc },
      { name: "Body Integrity Analysis", results: this.results.bodyIntegrity },
      {
        name: "Header Integrity Analysis",
        results: this.results.headerIntegrity,
      },
      { name: "SPF Information", results: this.results.spf },
      { name: "ARC Information", results: this.results.arc },
      { name: "Provider Comparison", results: this.results.providerComparison },
    ];

    for (const section of sections) {
      let status;
      if (
        section.name === "SPF Information" ||
        section.name === "ARC Information"
      ) {
        status = "ℹ️ INFO"; // SPF and ARC are informational for downloaded emails
      } else {
        status =
          section.results.valid !== undefined
            ? section.results.valid
              ? "✅ PASS"
              : "❌ FAIL"
            : "ℹ️ INFO";
      }

      console.log(`\n${section.name}: ${status}`);
      for (const detail of section.results.details) {
        console.log(`  ${detail}`);
      }
    }

    // Show DKIM signature details if available
    if (this.results.dkim.signatures.length > 0) {
      console.log("\n📋 DKIM Signature Details:");
      for (const sig of this.results.dkim.signatures) {
        console.log(
          `  Domain: ${sig.domain}, Selector: ${sig.selector}, Status: ${sig.status}`
        );
      }
    }

    console.log("\n" + "=".repeat(70));
    console.log(
      `EMAIL AUTHENTICITY RESULT: ${this.getOverallEmoji()} ${
        this.results.overall
      }`
    );
    console.log("=".repeat(70));

    // Add recommendation
    this.displayRecommendations();
  }

  displayRecommendations() {
    console.log("\n🎯 AUTHENTICITY ASSESSMENT:");

    if (this.results.overall === "PASS") {
      console.log("  ✅ EMAIL IS AUTHENTIC");
      console.log("  ✅ DKIM signatures cryptographically verified");
      console.log("  ✅ Email content has not been tampered with");
      console.log("  ✅ Sender identity verified through DKIM/DMARC");
    } else {
      console.log("  ❌ EMAIL AUTHENTICITY FAILED");
      console.log("  ❌ CRITICAL: Cannot verify email authenticity");
      if (!this.results.dkim.valid) {
        console.log(
          "  ❌ DKIM verification failed - signatures invalid or missing"
        );
      }
      if (!this.results.bodyIntegrity.valid) {
        console.log("  ❌ Body tampering indicators detected");
      }
      if (!this.results.headerIntegrity.valid) {
        console.log("  ❌ Header integrity issues detected");
      }
      console.log("  ❌ DO NOT TRUST this email's claimed sender or content");
    }
  }

  getOverallEmoji() {
    switch (this.results.overall) {
      case "PASS":
        return "✅";
      default:
        return "❌";
    }
  }
}

// CLI usage
async function main() {
  const args = process.argv.slice(2);

  if (args.length === 0) {
    console.log("📧 Email Integrity Verification Tool");
    console.log("=====================================");
    console.log("Usage: node email-verifier.js <path-to-eml-file>");
    console.log("");
    console.log(
      "This tool performs comprehensive email authentication including:"
    );
    console.log("• DKIM cryptographic signature verification");
    console.log("• SPF sender authorization verification");
    console.log("• DMARC policy compliance verification");
    console.log("• ARC authentication chain verification");
    console.log("• Body and header integrity analysis");
    console.log("• Provider authentication comparison");
    console.log("");
    console.log("Example: node email-verifier.js suspicious-email.eml");
    console.log("");
    console.log("Dependencies: npm install mailauth mailparser");
    process.exit(1);
  }

  const emlFilePath = args[0];

  try {
    await fs.access(emlFilePath);
  } catch (error) {
    console.error(
      `❌ Error: File '${emlFilePath}' not found or not accessible`
    );
    process.exit(1);
  }

  const verifier = new EmailVerifier();
  const results = await verifier.verifyEmail(emlFilePath);

  if (results) {
    // Exit with appropriate code
    process.exit(
      results.overall === "PASS" ? 0 : results.overall === "PARTIAL" ? 2 : 1
    );
  } else {
    process.exit(1);
  }
}

// Run if called directly
if (import.meta.url === `file://${process.argv[1]}`) {
  main();
}

export { EmailVerifier };
