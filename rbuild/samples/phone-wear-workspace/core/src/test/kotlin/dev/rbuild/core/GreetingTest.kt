package dev.rbuild.core

import org.junit.Assert.assertEquals
import org.junit.Test

class GreetingTest {
    @Test
    fun formatsPhoneDebugBanner() {
        assertEquals(
            "rbuild phone · debug (v100)",
            Greeting.banner("phone", "debug", 100)
        )
    }

    @Test
    fun formatsWearReleaseBanner() {
        assertEquals(
            "rbuild wear · release (v200)",
            Greeting.banner("wear", "release", 200)
        )
    }
}
