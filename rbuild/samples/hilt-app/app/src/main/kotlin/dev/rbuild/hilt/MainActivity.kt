package dev.rbuild.hilt

import android.os.Bundle
import androidx.activity.ComponentActivity
import dagger.hilt.EntryPoints
import dagger.hilt.android.AndroidEntryPoint
import dev.rbuild.hilt.lib.LibEntryPoint
import javax.inject.Inject

@AndroidEntryPoint
class MainActivity : ComponentActivity() {
    @Inject lateinit var greeting: String

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val fromEntryPoint = EntryPoints.get(applicationContext, LibEntryPoint::class.java).greeting()
        title = "$greeting / $fromEntryPoint"
    }
}
