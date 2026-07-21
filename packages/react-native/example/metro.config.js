const path = require('path');
const { getDefaultConfig, mergeConfig } = require('@react-native/metro-config');

// The example is a standalone app (not a workspace member). It resolves the
// library (@secure-bridge/react-native) from its source one level up, while
// pinning a single copy of react / react-native from the example's own
// node_modules.
const projectRoot = __dirname;
const libraryRoot = path.resolve(projectRoot, '..');
const libraryPkg = require('../package.json');

const defaultConfig = getDefaultConfig(projectRoot);
const defaultBlockList = defaultConfig.resolver.blockList;

/** @type {import('metro-config').MetroConfig} */
const config = {
  // Watch the library so edits to its src hot-reload in the example.
  watchFolders: [libraryRoot],
  resolver: {
    // Resolve the library's `secure-bridge-react-native-source` export to src.
    unstable_enablePackageExports: true,
    unstable_conditionNames: [
      'secure-bridge-react-native-source',
      'react-native',
      'require',
      'default',
    ],
    // Never resolve modules out of the library's own node_modules (avoids
    // duplicate react / react-native haste collisions).
    blockList: [
      ...(Array.isArray(defaultBlockList) ? defaultBlockList : [defaultBlockList]),
      new RegExp(`^${libraryRoot.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}/node_modules/.*`),
    ],
    extraNodeModules: new Proxy(
      { [libraryPkg.name]: libraryRoot },
      {
        get: (target, name) =>
          Object.prototype.hasOwnProperty.call(target, name)
            ? target[name]
            : path.join(projectRoot, 'node_modules', String(name)),
      },
    ),
  },
};

module.exports = mergeConfig(defaultConfig, config);
