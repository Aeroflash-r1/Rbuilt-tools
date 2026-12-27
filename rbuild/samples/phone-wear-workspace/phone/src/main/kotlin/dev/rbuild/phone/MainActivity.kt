package dev.rbuild.phone

import android.app.Activity
import android.graphics.Color
import android.os.Bundle
import android.util.TypedValue
import android.view.Gravity
import android.widget.TextView
import dev.rbuild.core.Greeting

class MainActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val label = TextView(this).apply {
            text = "${getString(R.string.app_name)}\n${Greeting.banner("Phone", BuildConfig.BUILD_TYPE, BuildConfig.VERSION_CODE)}\ndebug=${BuildConfig.DEBUG}"
            setTextColor(Color.WHITE)
            setBackgroundColor(Color.parseColor("#0F1419"))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 18f)
            gravity = Gravity.CENTER
        }
        setContentView(label)
    }
}
