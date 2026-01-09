from burp import IBurpExtender
from burp import IMessageEditorTabFactory
from burp import IMessageEditorTab
from burp import IExtensionStateListener
from burp import IContextMenuFactory
from burp import IBurpExtenderCallbacks
from javax.swing import JTextArea, JScrollPane, JMenuItem
from java.util import ArrayList
import bridge
import json


class BurpExtender(IBurpExtender, IMessageEditorTabFactory, IExtensionStateListener, IContextMenuFactory):
    
    def registerExtenderCallbacks(self, callbacks):
        self._callbacks = callbacks
        self._helpers = callbacks.getHelpers()
        callbacks.setExtensionName("Bridge Decryptor Pro")
        
        self.js_bridge = bridge.JsBridge(callbacks, 9999)
        self.js_bridge.start_server()
        
        callbacks.registerExtensionStateListener(self)
        callbacks.registerMessageEditorTabFactory(self)
        callbacks.registerContextMenuFactory(self)
        
        print("Extension loaded. Bridge listening on 9999.")
    
    def createNewInstance(self, controller, editable):
        return SimpleDecryptionTab(self, controller, editable,self.js_bridge)
    
    def extensionUnloaded(self):
        if hasattr(self, 'js_bridge'):
            self.js_bridge.stop_server()
    
    def createMenuItems(self, invocation):
        menu_list = ArrayList()
        tool = invocation.getToolFlag()
        
        if tool != IBurpExtenderCallbacks.TOOL_REPEATER:
            item_send = JMenuItem(
                "Send Decrypted to Repeater",
                actionPerformed=lambda x: self.decryptAndSendToRepeater(invocation)
            )
            menu_list.add(item_send)
        
        if tool == IBurpExtenderCallbacks.TOOL_REPEATER:
            item_encrypt = JMenuItem(
                "Encrypt Content",
                actionPerformed=lambda x: self.uiOnlyEncryptAction(invocation)
            )
            menu_list.add(item_encrypt)
        
        return menu_list
    
    def uiOnlyEncryptAction(self, invocation):
        bounds = invocation.getSelectionBounds()
        if bounds is None or bounds[0] == bounds[1]:
            return
        
        messages = invocation.getSelectedMessages()
        if not messages:
            return
        
        message_info = messages[0]
        request_bytes = message_info.getRequest()
        selected_bytes = request_bytes[bounds[0]:bounds[1]]
        original_text = self._helpers.bytesToString(selected_bytes)
        
        encrypted_text = self.js_bridge.send_task_and_wait(original_text, "ENCRYPT")
        
        if encrypted_text:
            prefix = request_bytes[:bounds[0]]
            suffix = request_bytes[bounds[1]:]
            new_request_bytes = self._helpers.stringToBytes(
                self._helpers.bytesToString(prefix) + 
                str(encrypted_text) + 
                self._helpers.bytesToString(suffix)
            )
            message_info.setRequest(new_request_bytes)
    

    
    # ========== MODIFY THIS FUNCTION ONLY ==========
    def extract_and_decrypt(self, content, isRequest):
        """
        Extract cipher from request/response and decrypt it.
        Returns: (plaintext, param_object_for_replacement)
        
        Modify this function to change extraction logic:
        - Change parameter name
        - Extract from body
        - Extract from JSON field
        """
        target_cipher = ""
        param_info = None
        
        if isRequest:
            requestInfo = self._helpers.analyzeRequest(content)
            for param in requestInfo.getParameters():
                if param.getName() == "data":
                    target_cipher = self._helpers.urlDecode(param.getValue())
                    param_info = param
                    break
        else:
            responseInfo = self._helpers.analyzeResponse(content)
            body_offset = responseInfo.getBodyOffset()
            body_bytes = content[body_offset:]
            target_cipher = self._helpers.bytesToString(body_bytes)
            target_cipher = json.loads(target_cipher)['form']['data']
        
        if not target_cipher:
            return "No found target_cipher", None
        
        cipher_str = str(target_cipher)
        cipher_str = self._helpers.urlDecode(cipher_str)
        plaintext = self.js_bridge.get_plaintext(cipher_str)
        if not plaintext and not isRequest:
            plaintext = self.js_bridge.send_task_and_wait(cipher_str,"DECRYPT")
        if not plaintext:
            return "decrypt fail:" + cipher_str, param_info
        return plaintext, param_info
    # ===============================================
    
    def decryptAndSendToRepeater(self, invocation):
            instances = invocation.getSelectedMessages()
            if not instances:
                return
            
            for messageInfo in instances:
                request_bytes = messageInfo.getRequest()
                if not request_bytes:
                    continue
                
                plaintext, param_info = self.extract_and_decrypt(request_bytes, True)
                
                if plaintext and param_info:
                    clean_plain = self._clean_json(plaintext)
                    
                    # Get the offsets from the parameter info
                    start_offset = param_info.getValueStart()
                    end_offset = param_info.getValueEnd()
                    
                    # Slice the original bytes to preserve everything else exactly as is
                    prefix = request_bytes[:start_offset]
                    suffix = request_bytes[end_offset:]
                    
                    # combine: prefix + decrypted_text + suffix
                    new_request_string = (
                        self._helpers.bytesToString(prefix) + 
                        clean_plain + 
                        self._helpers.bytesToString(suffix)
                    )
                    
                    new_request_bytes = self._helpers.stringToBytes(new_request_string)
                    
                    service = messageInfo.getHttpService()
                    self._callbacks.sendToRepeater(
                        service.getHost(),
                        service.getPort(),
                        service.getProtocol() == "https",
                        new_request_bytes,
                        "Decrypted"
                    )
    
    def _clean_json(self, raw_plain):
            # Repeater: Do not parse, return raw string to preserve order
            if isinstance(raw_plain, (str, unicode)):
                return raw_plain
            
            try:
                return json.dumps(raw_plain, ensure_ascii=False)
            except:
                return str(raw_plain)


class SimpleDecryptionTab(IMessageEditorTab):
    
    def __init__(self, extender, controller, editable,js_bridge):
        self._extender = extender
        self._helpers = extender._helpers
        self._textArea = JTextArea()
        self._textArea.setLineWrap(True)
        self._textArea.setWrapStyleWord(True)
        self._textArea.setEditable(False)
        self._scrollPane = JScrollPane(self._textArea)
        self._currentMessage = None
        self.js_bridge = js_bridge
    
    def getTabCaption(self):
        return "Decrypted"
    
    def getUiComponent(self):
        return self._scrollPane
    
    def isEnabled(self, content, isRequest):
        return content is not None
    
    def setMessage(self, content, isRequest):
        if content:
            try:
                plaintext, _ = self._extender.extract_and_decrypt(content, isRequest)
                if plaintext:
                    formatted = self._format_json(plaintext)
                    self._textArea.setText(formatted)
                else:
                    self._textArea.setText("No encrypted data found or decryption failed.")
            except Exception as e:
                self._textArea.setText("Error: " + str(e))
        else:
            self._textArea.setText("")
        
        self._currentMessage = content
    
    def _format_json(self, raw_plain):
            # UI Tab: Parse and pretty-print for readability
            try:
                if isinstance(raw_plain, (str, unicode)):
                    json_obj = json.loads(raw_plain)
                else:
                    json_obj = raw_plain
                # indent=4 makes it pretty
                return json.dumps(json_obj, indent=4, sort_keys=False, ensure_ascii=False)
            except:
                return str(raw_plain)
    
    def getMessage(self):
        return self._currentMessage
    
    def isModified(self):
        return False