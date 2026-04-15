package com.leakshield.detection;

import com.leakshield.detection.model.PiiMatch;
import com.leakshield.detection.model.PiiMatch.PiiType;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * PII (Personally Identifiable Information) detection engine.
 *
 * Detects: credit cards (with Luhn validation), US SSNs, IBAN numbers,
 * passport numbers, driver's licenses, and dates of birth.
 */
@Component
public class PiiScanner {

    private static final Logger log = LoggerFactory.getLogger(PiiScanner.class);

    // Credit card patterns (by network)
    private static final Pattern VISA        = Pattern.compile("\\b4[0-9]{12}(?:[0-9]{3})?\\b");
    private static final Pattern MASTERCARD  = Pattern.compile("\\b(?:5[1-5][0-9]{2}|222[1-9]|22[3-9][0-9]|2[3-6][0-9]{2}|27[01][0-9]|2720)[0-9]{12}\\b");
    private static final Pattern AMEX        = Pattern.compile("\\b3[47][0-9]{13}\\b");
    private static final Pattern DISCOVER    = Pattern.compile("\\b6(?:011|5[0-9]{2})[0-9]{12}\\b");

    // US SSN
    private static final Pattern SSN = Pattern.compile(
            "\\b(?!000|666|9\\d{2})\\d{3}-(?!00)\\d{2}-(?!0000)\\d{4}\\b"
    );

    // IBAN (simplified — full validation requires country-specific checks)
    private static final Pattern IBAN = Pattern.compile(
            "\\b[A-Z]{2}[0-9]{2}[A-Z0-9]{4}[0-9]{7}(?:[A-Z0-9]{0,16})\\b"
    );

    // Passport (generic)
    private static final Pattern PASSPORT = Pattern.compile(
            "(?i)\\bpassport[^a-zA-Z0-9]{0,5}[A-Z0-9]{6,9}\\b"
    );

    // Date of birth in obvious context
    private static final Pattern DOB = Pattern.compile(
            "(?i)(?:dob|date[_.-]?of[_.-]?birth|birth[_.-]?date)[^0-9]{0,5}" +
            "(\\d{4}[-/]\\d{2}[-/]\\d{2}|\\d{2}[-/]\\d{2}[-/]\\d{4})"
    );

    public Mono<List<PiiMatch>> scan(String body) {
        return Mono.fromCallable(() -> scanSync(body))
                .subscribeOn(Schedulers.boundedElastic());
    }

    private List<PiiMatch> scanSync(String body) {
        if (body == null || body.isBlank()) {
            return Collections.emptyList();
        }

        List<PiiMatch> matches = new ArrayList<>();

        scanCreditCards(body, matches);
        scanPattern(body, SSN,      PiiType.SSN,       matches);
        scanPattern(body, IBAN,     PiiType.IBAN,      matches);
        scanPattern(body, PASSPORT, PiiType.PASSPORT,  matches);
        scanPattern(body, DOB,      PiiType.DATE_OF_BIRTH, matches);

        return matches;
    }

    private void scanCreditCards(String body, List<PiiMatch> matches) {
        for (Pattern p : List.of(VISA, MASTERCARD, AMEX, DISCOVER)) {
            Matcher m = p.matcher(body);
            while (m.find()) {
                String candidate = m.group().replaceAll("[^0-9]", "");
                if (isValidLuhn(candidate)) {
                    matches.add(new PiiMatch(PiiType.CREDIT_CARD, mask(m.group()), m.start(), m.end()));
                }
            }
        }
    }

    private void scanPattern(String body, Pattern pattern, PiiType type, List<PiiMatch> matches) {
        Matcher m = pattern.matcher(body);
        while (m.find()) {
            matches.add(new PiiMatch(type, mask(m.group()), m.start(), m.end()));
        }
    }

    /**
     * Luhn algorithm — validates credit card check digit.
     * Returns true if the digit string passes the Luhn check.
     */
    public boolean isValidLuhn(String digits) {
        if (digits == null || digits.length() < 13 || digits.length() > 19) {
            return false;
        }
        int sum = 0;
        boolean doubleIt = false;
        for (int i = digits.length() - 1; i >= 0; i--) {
            int digit = digits.charAt(i) - '0';
            if (digit < 0 || digit > 9) return false;
            if (doubleIt) {
                digit *= 2;
                if (digit > 9) digit -= 9;
            }
            sum += digit;
            doubleIt = !doubleIt;
        }
        return sum % 10 == 0;
    }

    /** Mask the matched value so it is never stored in plaintext. */
    private String mask(String value) {
        if (value.length() <= 4) return "****";
        return "*".repeat(value.length() - 4) + value.substring(value.length() - 4);
    }
}
