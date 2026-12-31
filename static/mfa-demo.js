const form = document.querySelector('#demo-form');
const userField = document.querySelector('#demo-user');
const passwordField = document.querySelector('#demo-password');
const statusBox = document.querySelector('#demo-status');
const eventList = document.querySelector('#demo-events');
const pause = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

form.querySelector('button[type="button"]').addEventListener('click', async () => {
  const submit = form.querySelector('button[type="button"]');
  if (!userField.value.trim() || !passwordField.value) {
    statusBox.hidden = false;
    statusBox.textContent = 'Enter dummy demonstration values to continue.';
    return;
  }
  userField.value = '';
  passwordField.value = '';
  userField.disabled = true;
  passwordField.disabled = true;
  submit.disabled = true;
  statusBox.hidden = false;
  statusBox.textContent = 'Simulation started. These are not real authentication prompts.';
  const steps = [
    'Simulated MFA approval request',
    'Second simulated approval request',
    'Repeated approval attempts warning',
    'Simulation completed',
  ];
  for (const step of steps) {
    const item = document.createElement('li');
    item.textContent = step;
    eventList.append(item);
    await pause(450);
  }
  try {
    const response = await fetch('/api/demo/mfa-fatigue', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ confirmed: true, user_id: 'asha@example.com' }),
    });
    const result = await response.json();
    if (!response.ok) throw new Error(result.detail || 'Demo event generation failed.');
    statusBox.textContent = 'Simulation completed. No credentials were sent or saved; no real MFA request was made.';
    eventList.replaceChildren();
    for (const event of result.events) {
      const item = document.createElement('li');
      item.textContent = `${event.event_type.replaceAll('_', ' ')} · ${event.timestamp} · simulated`;
      eventList.append(item);
    }
    const login = result.login_analysis;
    const analysis = document.createElement('p');
    analysis.textContent = `Module C simulated login ${login.login_id}: ${login.status}. Signals: ${login.signals.length ? login.signals.join(', ') : 'none'}.`;
    eventList.after(analysis);
    const correlation = result.correlation;
    const linked = document.createElement('p');
    linked.textContent = `Correlated incident ${correlation.correlation_id}: ${correlation.user_id}; confidence ${correlation.confidence_score}; ${correlation.time_difference_hours} hours.`;
    analysis.after(linked);
    const timelineTitle = document.createElement('h2');
    timelineTitle.textContent = 'Complete simulated incident timeline';
    linked.after(timelineTitle);
    const timeline = document.createElement('ol');
    timeline.className = 'demo-events';
    for (const item of result.timeline.timeline) {
      const row = document.createElement('li');
      row.textContent = `${item.timestamp || 'Time unavailable'} · ${item.event_type} · ${item.event_id} · ${item.simulated ? 'simulated' : 'detector/evidence'}`;
      timeline.append(row);
    }
    timelineTitle.after(timeline);
  } catch {
    statusBox.textContent = 'The local simulation could not return event metadata. Dummy values were already cleared.';
  }
});
