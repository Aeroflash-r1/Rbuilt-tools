package dev.rbuild.wear

import android.app.Activity
import android.graphics.Color
import android.os.Bundle
import android.util.TypedValue
import android.view.Gravity
import android.widget.TextView
import dev.rbuild.core.Greeting

class WearActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val label = TextView(this).apply {
            text = "${getString(R.string.app_name)}\n${Greeting.banner("Wear OS", BuildConfig.BUILD_TYPE, BuildConfig.VERSION_CODE)}"
            setTextColor(Color.WHITE)
            setBackgroundColor(Color.BLACK)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f)
            gravity = Gravity.CENTER
        }
        setContentView(label)
    }
}
