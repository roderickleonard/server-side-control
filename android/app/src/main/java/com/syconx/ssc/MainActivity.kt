package com.syconx.ssc

import android.content.pm.ApplicationInfo
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import com.syconx.ssc.ui.ConnectScreen
import com.syconx.ssc.ui.MainScreen
import com.syconx.ssc.ui.PanelViewModel
import com.syconx.ssc.ui.theme.ServerSideControlTheme

class MainActivity : ComponentActivity() {

    private val viewModel: PanelViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Server details stay out of screenshots and the recent-apps preview
        // (debug builds allow screenshots for testing).
        if ((applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) == 0) {
            window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        }
        enableEdgeToEdge()
        setContent {
            ServerSideControlTheme {
                val credentials by viewModel.credentials.collectAsState()
                val connect by viewModel.connect.collectAsState()
                val current = credentials
                if (current == null) {
                    ConnectScreen(connect, viewModel.lastAddress, viewModel::connect)
                } else {
                    MainScreen(viewModel, current)
                }
            }
        }
    }
}
