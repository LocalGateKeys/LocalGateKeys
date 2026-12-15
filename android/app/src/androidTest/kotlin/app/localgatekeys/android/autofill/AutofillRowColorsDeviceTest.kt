package app.localgatekeys.android.autofill

import android.content.Context
import android.content.res.Configuration
import android.graphics.Color
import android.graphics.drawable.ColorDrawable
import android.view.View
import android.view.ViewGroup
import android.widget.FrameLayout
import android.widget.TextView
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import app.localgatekeys.android.R
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * The autofill dropdown row must stay readable in light and dark mode: it paints its own surface, and the title
 * and username contrast with it (a dark-mode report had white titles on a white popup).
 */
@RunWith(AndroidJUnit4::class)
class AutofillRowColorsDeviceTest {
    private fun inflate(night: Boolean): View {
        val base = InstrumentationRegistry.getInstrumentation().targetContext
        val config = Configuration(base.resources.configuration).apply {
            uiMode = (uiMode and Configuration.UI_MODE_NIGHT_MASK.inv()) or
                (if (night) Configuration.UI_MODE_NIGHT_YES else Configuration.UI_MODE_NIGHT_NO)
        }
        val ctx: Context = base.createConfigurationContext(config)
        val row = Presentations.row(ctx, "example.com", "user@example.com")
        var view: View? = null
        InstrumentationRegistry.getInstrumentation().runOnMainSync {
            view = row.apply(ctx, FrameLayout(ctx) as ViewGroup)
        }
        return view!!
    }

    private fun luminance(c: Int) = (0.2126 * Color.red(c) + 0.7152 * Color.green(c) + 0.0722 * Color.blue(c)) / 255

    private fun assertReadable(night: Boolean) {
        val v = inflate(night)
        val bg = (v.background as ColorDrawable).color
        for (id in listOf(R.id.autofill_title, R.id.autofill_subtitle)) {
            val text = v.findViewById<TextView>(id).currentTextColor
            val gap = kotlin.math.abs(luminance(text) - luminance(bg))
            assertTrue("night=$night id=$id text=${Integer.toHexString(text)} bg=${Integer.toHexString(bg)}", gap > 0.45)
        }
    }

    @Test fun rowIsReadableInLightMode() = assertReadable(night = false)

    @Test fun rowIsReadableInDarkMode() = assertReadable(night = true)
}
