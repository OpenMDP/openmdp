Pod::Spec.new do |s|
  s.name           = 'MdpPlatform'
  s.version        = '0.1.0'
  s.summary        = 'Platform hooks for the MDP demo app: store paths, network changes.'
  s.description    = s.summary
  s.license        = 'MIT OR Apache-2.0'
  s.author         = 'MDP'
  s.platforms      = { :ios => '16.4' }
  s.source         = { git: '' }
  s.static_framework = true

  s.dependency 'ExpoModulesCore'

  s.pod_target_xcconfig = {
    'DEFINES_MODULE' => 'YES',
    'SWIFT_COMPILATION_MODE' => 'wholemodule'
  }

  s.source_files = "**/*.{h,m,swift}"
end
