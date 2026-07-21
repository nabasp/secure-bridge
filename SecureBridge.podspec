# CocoaPods manifest — secondary iOS distribution channel alongside SwiftPM
# (the source-based SwiftPM path via the root Package.swift remains primary).
#
# The library is pure Swift with no external dependencies; CryptoKit and WebKit
# are system frameworks and link automatically.
#
# Version comes from the POD_VERSION env, set by release-ios.yml from the pushed
# v* tag. `pod trunk push` evaluates this podspec with that env and stores the
# resolved JSON in the CocoaPods trunk spec repo, so consumers get the concrete
# version. See docs/RELEASING.md.
Pod::Spec.new do |s|
  s.name             = 'SecureBridge'
  s.version          = ENV.fetch('POD_VERSION', '0.0.0')
  s.summary          = 'Security-first transport layer between WebView web apps and native iOS hosts.'
  s.homepage         = 'https://github.com/nabasp/secure-bridge'
  s.license          = { :type => 'MIT', :file => 'LICENSE' }
  s.author           = { 'nabasp' => 'nabasp06@gmail.com' }
  s.source           = { :git => 'https://github.com/nabasp/secure-bridge.git', :tag => "v#{s.version}" }

  s.ios.deployment_target = '14.0'
  s.swift_versions   = ['5.9']

  s.source_files     = 'ios/SecureBridge/Sources/SecureBridge/**/*.swift'
  s.frameworks       = 'Foundation', 'WebKit', 'CryptoKit'
end
