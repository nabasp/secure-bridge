import { useEffect, useRef, useState } from 'react';
import { Platform, SafeAreaView, StyleSheet, Text, View } from 'react-native';
import WebView from 'react-native-webview';
import { useSecureBridge, type SecureBridgeMode } from '@secure-bridge/react-native';

// DEMO ONLY: the web-react example served from the dev server. Uses localhost
// (a secure context, so the web SDK's crypto.subtle is available). On Android,
// run `adb reverse tcp:5173 tcp:5173` first; on the iOS simulator localhost
// reaches the host directly.
const DEV_SERVER_URL = 'http://localhost:5173';

export default function App() {
  const [mode, setMode] = useState<SecureBridgeMode>('auth');

  // Recreate the WebView (and re-attach) when the mode toggles, mirroring the
  // Android/iOS demos. `key` forces a fresh wrapper + native WebView.
  return <Demo key={mode} mode={mode} onToggleMode={setMode} />;
}

function Demo({
  mode,
  onToggleMode,
}: {
  mode: SecureBridgeMode;
  onToggleMode: (next: SecureBridgeMode) => void;
}) {
  // The ref goes on a wrapping <View>, not the <WebView>: react-native-webview's
  // ref is an imperative handle, not a native node. The bridge descends from
  // this view to find the underlying WebView.
  const containerRef = useRef<View>(null);
  const { bridge, attached, ready, error } = useSecureBridge(containerRef, {
    allowedOrigins: [DEV_SERVER_URL],
    mode,
    debug: true, // DEMO ONLY: also whitelists the http:// dev origin
  });
  const [received, setReceived] = useState<string[]>([]);

  useEffect(() => {
    if (!bridge) return;
    const offMessage = bridge.onMessage((data) => {
      setReceived((prev) => [JSON.stringify(data), ...prev].slice(0, 5));
    });
    // Parity with the Android/iOS demos.
    const offEcho = bridge.respondTo('echo', (payload) => payload);
    const offInfo = bridge.respondTo('getDeviceInfo', () => ({
      platform: Platform.OS === 'ios' ? 'iOS' : 'Android',
      model: `React Native ${Platform.OS}`,
      os: `${Platform.OS} ${String(Platform.Version)}`,
    }));
    const offTamper = bridge.respondTo('tamper', () => ({
      injected: false,
      note: 'raw-channel injection is not exposed in the RN demo',
    }));
    return () => {
      offMessage();
      offEcho();
      offInfo();
      offTamper();
    };
  }, [bridge]);

  return (
    <SafeAreaView style={styles.container}>
      <View style={styles.header}>
        <View style={[styles.dot, { backgroundColor: ready ? '#2e9e44' : '#d98324' }]} />
        <Text style={styles.status}>{ready ? 'Bridge: READY' : 'Bridge: connecting…'}</Text>
        <Text
          style={styles.toggle}
          onPress={() => onToggleMode(mode === 'auth' ? 'encrypted' : 'auth')}
        >
          {mode === 'auth' ? 'Mode 1 → 2' : 'Mode 2 → 1'}
        </Text>
      </View>
      {error && <Text style={styles.error}>✗ {error.code}</Text>}
      {received.length > 0 && (
        <Text style={styles.messages} numberOfLines={2}>
          ← {received.join('  ')}
        </Text>
      )}
      {/* The ref is on this wrapper; attach-before-load: withhold the real
          source until the bridge is attached. */}
      <View ref={containerRef} style={styles.webview}>
        <WebView
          source={attached ? { uri: DEV_SERVER_URL } : undefined}
          originWhitelist={['*']}
          style={StyleSheet.absoluteFill}
        />
      </View>
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  container: { flex: 1 },
  header: {
    flexDirection: 'row',
    alignItems: 'center',
    paddingHorizontal: 12,
    paddingVertical: 8,
    gap: 8,
  },
  dot: { width: 10, height: 10, borderRadius: 5 },
  status: { fontWeight: '600', flex: 1 },
  toggle: { color: '#2563eb', fontWeight: '600' },
  error: { color: '#c0392b', paddingHorizontal: 12, fontFamily: 'monospace' },
  messages: { paddingHorizontal: 12, paddingBottom: 4, color: '#555', fontSize: 12 },
  webview: { flex: 1 },
});
