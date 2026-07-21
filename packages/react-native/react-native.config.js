// Autolinking hints. The native module is a backward-compatible (non-codegen)
// package, so we point Android autolinking at the ReactPackage explicitly.
module.exports = {
  dependency: {
    platforms: {
      android: {
        packageImportPath: 'import dev.securebridge.reactnative.SecureBridgeRNPackage;',
        packageInstance: 'new SecureBridgeRNPackage()',
      },
      ios: {},
    },
  },
}
