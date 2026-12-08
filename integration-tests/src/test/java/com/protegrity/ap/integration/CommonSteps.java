package com.protegrity.ap.integration;

import com.protegrity.ap.java.Protector;
import com.protegrity.ap.java.ProtectorException;
import com.protegrity.ap.java.SessionObject;
import com.protegrity.ap.java.sso.CredentialsException;
import com.protegrity.ap.java.sso.SsoCredentials;
import io.cucumber.java.Before;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.And;

import static org.junit.Assert.*;

/**
 * Common step definitions shared across all feature files.
 */
public class CommonSteps {
    private final TestContext testContext;
    
    public CommonSteps(TestContext testContext) {
        this.testContext = testContext;
    }
    
    @Before
    public void setUp() {
        testContext.reset();
    }
    
    @Given("the Application Protector Java SDK is initialized")
    public void theApplicationProtectorJavaSDKIsInitialized() throws ProtectorException {
        Protector protector = Protector.getProtector();
        assertNotNull("Protector should be initialized", protector);
        testContext.setProtector(protector);
        
        // Create default session with superuser
        SessionObject session = protector.createSession("superuser");
        testContext.setSession(session);
    }
    
    // Passes with either the legacy variables or a `pty auth login` sign-in.
    @And("Developer Edition credentials are available")
    public void theEnvironmentVariablesAreSet() throws CredentialsException {
        if (System.getenv("DEV_EDITION_EMAIL") != null
                && System.getenv("DEV_EDITION_PASSWORD") != null
                && System.getenv("DEV_EDITION_API_KEY") != null) {
            return;
        }
        assertNotNull("Set DEV_EDITION_EMAIL, DEV_EDITION_PASSWORD and DEV_EDITION_API_KEY, or run `pty auth login`.",
            SsoCredentials.load());
    }
    
    @And("a policy is deployed with required data elements and user {string} is present")
    public void aPolicyIsDeployedWithRequiredDataElementsAndUserIsPresent(String user) {
        testContext.setCurrentUser(user);
    }
    
    @Given("the current user is set to {string}")
    public void theCurrentUserIsSetTo(String user) {
        testContext.setCurrentUser(user);
    }
    
    @And("a policy is deployed with required data elements, users and permissions required to test the scenario")
    public void aPolicyIsDeployedWithRequiredDataElementsUsersAndPermissions() {
        // Policy is assumed to be deployed on the server
        // This is a placeholder for policy validation
    }
}
