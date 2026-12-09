require 'spec_helper_acceptance'

RSpec.context 'ssh_authorized_key: User created after prefetch' do
  test_name 'should not lose existing keys when the user is created after prefetch'

  let(:first_user) { "pl#{rand(999_999).to_i}" }
  let(:late_user) { "pl#{rand(999_999).to_i}" }
  let(:late_uid) { 50_000 + rand(10_000) }
  let(:late_auth_keys) { "/home/#{late_user}/.ssh/authorized_keys" }
  let(:managed_line) { "ssh-rsa latekey #{late_user}@example" }
  let(:unmanaged_lines) { ['# hand-maintained comment', 'ssh-rsa unmanagedkey unmanaged@example'] }

  let(:manifest) do
    <<-MANIFEST
    user { '#{first_user}':
      ensure     => present,
      managehome => true,
    }
    ssh_authorized_key { '#{first_user}@example':
      ensure => present,
      user   => '#{first_user}',
      type   => 'ssh-rsa',
      key    => 'firstkey',
      before => User['#{late_user}'],
    }
    user { '#{late_user}':
      ensure     => present,
      uid        => #{late_uid},
      managehome => true,
    }
    ssh_authorized_key { '#{late_user}@example':
      ensure => present,
      user   => '#{late_user}',
      type   => 'ssh-rsa',
      key    => 'latekey',
    }
    MANIFEST
  end

  linux_agents = posix_agents.reject { |agent| agent['platform'].include?('osx') }

  def write_late_auth_keys(agent, lines, redirect)
    quoted_lines = lines.map { |line| "'#{line}'" }.join(' ')
    on(agent, "printf '%s\\n' #{quoted_lines} #{redirect} #{late_auth_keys}")
  end

  after(:each) do
    linux_agents.each do |agent|
      [first_user, late_user].each do |user|
        on(agent, puppet_resource('user', user, 'ensure=absent'))
        on(agent, "rm -rf /home/#{user}")
      end
    end
  end

  linux_agents.each do |agent|
    it "#{agent} should not rewrite authorized_keys when the key is already present" do
      apply_manifest_on(agent, manifest, catch_failures: true)
      write_late_auth_keys(agent, unmanaged_lines, '>>')
      original_content = on(agent, "cat #{late_auth_keys}").stdout
      on(agent, "userdel #{late_user}")

      apply_manifest_on(agent, manifest, catch_failures: true) do |res|
        fail_test "#{late_user}@example was recreated" if res.stdout.include?("Ssh_authorized_key[#{late_user}@example]/ensure: created")
      end
      on(agent, "cat #{late_auth_keys}") do |res|
        fail_test "#{late_auth_keys} was rewritten" unless res.stdout == original_content
      end
    end

    it "#{agent} should keep unmanaged keys and comments when adding the key" do
      apply_manifest_on(agent, manifest, catch_failures: true)
      write_late_auth_keys(agent, unmanaged_lines, '>')
      on(agent, "userdel #{late_user}")

      apply_manifest_on(agent, manifest, catch_failures: true)
      on(agent, "cat #{late_auth_keys}") do |res|
        (unmanaged_lines + [managed_line]).each do |line|
          fail_test "#{late_auth_keys} is missing '#{line}'" unless res.stdout.include?(line)
        end
      end
    end
  end
end
