// Xenoid JS automation task template. Await each action in order.
// A selector may combine text, textContains, id, desc, and className; index is zero-based.
// Plan mode runs the code without a device: lookups return null, and exists returns false.

export default async function task(xenoid, {ui, device} = xenoid) {
  await xenoid.launch('com.android.settings/.Settings');
  const network = {textContains: 'Network & internet'};
  if (await ui.waitFor(network, 5000)) await ui.tap(network);
  await device.home();
  return { ok: true };
}
