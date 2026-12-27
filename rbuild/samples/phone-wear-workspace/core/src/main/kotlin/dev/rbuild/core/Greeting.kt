package dev.rbuild.core

object Greeting {
    fun banner(formFactor: String, buildType: String, versionCode: Int): String {
        return "rbuild $formFactor · $buildType (v$versionCode)"
    }
}
