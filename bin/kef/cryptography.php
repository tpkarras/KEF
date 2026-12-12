<?php
namespace tpkarras\KEF;

//Encrypt Data to KEF format
function encryptData($data, array $passphrase, string $cipher, int $byte_range = 0, int $multi_encrypt_split = 0, $output = null, callable|null $progress = null){

	if(empty($data) || empty($passphrase) || empty($cipher) || $byte_range < 0 || $multi_encrypt_split < 0 || is_string($output) && empty($output)){
	
	throw new \tpkarras\KEF\Exceptions\MissingRequiredParametersError();

	}
	
	if(!is_resource($data) && !is_string($data) || !is_null($output) && !is_resource($output) && !is_string($output)){
	
	throw new \tpkarras\KEF\Exceptions\InvalidValueError();
		
	}
	
	if(is_resource($data) && fstat($data)["size"] == 0){
		
	throw new \tpkarras\KEF\Exceptions\ContentsCannotBeEmptyError();
	
	}

//Check if passphrases are non-empty strings
foreach($passphrase as $p){
	
	if(!is_string($p)){
		
	throw new \tpkarras\KEF\Exceptions\InvalidValueError("Passphrase in array is not a string");

	}

	if(empty($p)){

	throw new \tpkarras\KEF\Exceptions\InvalidValueError("Passphrase cannot be empty");
	
	}

}

//Check for GCM/CCM mode
	if(!preg_match("/gcm$|ccm$/", $cipher)){

	throw new \tpkarras\KEF\Exceptions\InvalidValueError("Cipher is not GCM/CCM");

	}

//Check if byte range is within the MIN/MAX range
	if($byte_range != 0 && ($byte_range < \tpkarras\KEF\Settings\MIN_BYTES || $byte_range > \tpkarras\KEF\Settings\MAX_BYTES)){
	
	throw new \tpkarras\KEF\Exceptions\InvalidValueError("Byte range is not within range");

	}

//If byte range is 0, set default byte range parameter
	if($byte_range == 0){

	$byte_range = \tpkarras\KEF\Settings\DEFAULT_BYTE_RANGE;

	}

//Fix data path if Windows
	if(is_string($data) && strpos(strtolower(PHP_OS), "win") !== false){
		
	$data = str_replace(["\t", "\n", "\r", "\v", "\e", "\f", "\x"], ["\\t", "\\n", "\\r", "\\v", "\\e", "\\f", "\\x"], $data);

	}

//Convert cipher to array for header insertion
$cipher_octet = \tpkarras\KEF\Tools\convertCipher($cipher);

//Check optional output path for forbidden characters, check if file exists and check if writable
	if(!is_null($output)){
	
		if(is_string($output)){
		
		$slash = "/";

			if(strpos(strtolower(PHP_OS), "win") !== false){
			
			$excluded_characters = "/[\<\>\:\|\?\*]|CON|PRN|AUX|NUL|COM1|COM2|COM3|COM4|COM5|COM6|COM7|COM8|COM9|LPT1|LPT2|LPT3|LPT4|LPT5|LPT6|LPT7|LPT8|LPT9/";

				if(strpos($output, "\\") !== false){
				
				$slash = "\\";
				$output = str_replace(["\t", "\n", "\r", "\v", "\e", "\f", "\x"], ["\\t", "\\n", "\\r", "\\v", "\\e", "\\f", "\\x"], $output);

				}

			foreach(explode($slash, $output) as $k => $v){
			
				if($k == 0 && preg_match("/^[A-Z]{1}\:$/", $v)){
					
				continue;
				
				}

				if(preg_match($excluded_characters, $v)){
				
				throw new \tpkarras\KEF\Exceptions\InvalidValueError("Excluded characters found");

				}
				
			}
			
			}

		foreach(str_split($output) as $v){
		
			if(\tpkarras\KEF\Tools\convertCharacter($v) <= 31){

			throw new \tpkarras\KEF\Exceptions\InvalidValueError("Excluded characters found");

			}

		}

		if(strpos($output, $slash) !== false && !is_dir(preg_replace("/".preg_quote($slash)."[^".preg_quote($slash)."]+$/", "", $output))){

		throw new \tpkarras\KEF\Exceptions\InvalidValueError("Not a directory");
		
		}

		if(is_file($output)){
		
		throw new \tpkarras\KEF\Exceptions\FileError(0);

		}

		if(file_put_contents($output, "") === false){
		
		throw new \tpkarras\KEF\Exceptions\FileError(1);

		}

		$file = fopen($output, "wb");

		} else {
		
			if (isset(stream_get_meta_data($output)['uri']) && is_writable(stream_get_meta_data($output)['uri'])) {
				
			throw new \tpkarras\KEF\Exceptions\FileError(1);
				
			}
		
		$file = $output;
		
		}
	
	}
	
//Create buffers
	$tmp = tmpfile();
	$buffer = array();

//Load data
	if(is_resource($data)){

	$total_length = fstat($data)["size"];
	
	$checksum = hash_init('md5');
	hash_update_stream($checksum, $data);
	$checksum = hash_final($checksum);
	rewind($data);
	
	$content_type = mime_content_type($data);
	
	} else if(is_file($data)){
	
	$total_length = filesize($data);

	$checksum = md5_file($data);

	$data = fopen($data, "rb");

	$content_type = mime_content_type($data);

	} else {
		
	$checksum = md5($data);
	
	$total_length = strlen($data);
	
	$tmp_data = tmpfile();

	fwrite($tmp_data, $data);
	
	$data = $tmp_data;
	
	rewind($data);

	$content_type = mime_content_type($data);

	}

//Prepare for encryption
$current_data = "";

$current_range = 0;

//Check if cipher supports IV
$iv_l = \tpkarras\KEF\Tools\supportsIV($cipher);

//For more than one passphrase
	if(count($passphrase) > 1){

	$multi_encrypt_split_current = 0;

//Set default multi-encrypt split parameter if 0
		if($multi_encrypt_split == 0){

		$multi_encrypt_split = \tpkarras\KEF\Settings\DEFAULT_BYTE_MULTI_ENCRYPT_SPLIT;

		} 

//Check if multi-encrypt split not greater than maximum number of ranges
		if ($multi_encrypt_split > intval(floor(ceil($total_length / $byte_range) / count($passphrase)))){

		throw new \tpkarras\KEF\Exceptions\InvalidValueError("Multi-encrypt split exceeds maximum number of ranges.");

		}

	}

//Encode header
$octets = "";
$temp_octets = "";

foreach($cipher_octet as $v){
	
$temp_octets .= \tpkarras\KEF\Tools\encodeOctet($v);

}

$octets .= \tpkarras\KEF\Tools\encodeOctet(strlen($temp_octets)).$temp_octets;

$temp_octets = "";
$remainder_length = $total_length;

while($remainder_length > 0){
	
	if($remainder_length >= 2147483647){

	$temp_character = \tpkarras\KEF\Tools\convertCharacter(2147483647);
	$remainder_length = $remainder_length - 2147483647;

	} else {
		
	$temp_character = \tpkarras\KEF\Tools\convertCharacter($remainder_length);
	$remainder_length = 0;

	}

$temp_octets .= \tpkarras\KEF\Tools\encodeOctet(strlen($temp_character)).$temp_character;
	
}

unset($remainder_length);
unset($temp_character);

$octets .= \tpkarras\KEF\Tools\encodeOctet(strlen($temp_octets)).$temp_octets;

$temp_octets = \tpkarras\KEF\Tools\convertCharacter($byte_range);
$octets .= \tpkarras\KEF\Tools\encodeOctet(strlen($temp_octets)).$temp_octets;

$temp_octets = \tpkarras\KEF\Tools\convertCharacter($multi_encrypt_split);
$octets .= \tpkarras\KEF\Tools\encodeOctet(strlen($temp_octets)).$temp_octets;

$temp_octets = "";

foreach(str_split($content_type, 1) as $v){
	
$temp_octets .= \tpkarras\KEF\Tools\encodeOctet(\tpkarras\KEF\Tools\convertCharacter($v));

}

$octets .= \tpkarras\KEF\Tools\encodeOctet(strlen($temp_octets)).$temp_octets;

$temp_octets = "";

foreach(str_split($checksum, 2) as $v){
	
$temp_octets .= \tpkarras\KEF\Tools\encodeOctet(hexdec($v));

}

$octets .= \tpkarras\KEF\Tools\encodeOctet(strlen($temp_octets)).$temp_octets;

$temp_octets = "";

//Initialize passphrase
$current_passphrase = reset($passphrase);

	if(!is_null($progress)){
		
	$current_progress = 0;
	$progress($current_progress, $total_length);
	
	}

//Encryption loop
while($current_range < intval(ceil($total_length / $byte_range))){

//Generate IV if supported
	if(!$iv_l){
	
	$iv = null;

	} else {
	
	$iv = random_bytes($iv_l);

	}

//Initialize tag variable
$tag = null;

//Read data
$r = fread($data, $byte_range);

	if(!is_null($progress)){

	$current_progress = $current_progress + strlen($r);
		
	}

//Call encryption function
$row = openssl_encrypt($r, $cipher, $current_passphrase, OPENSSL_RAW_DATA, $iv, $tag, $octets.\tpkarras\KEF\Tools\encodeOctet($current_range));

	if(is_bool($row) || is_null($row)){
	
	throw new \tpkarras\KEF\Exceptions\OpenSSLError();

	}

//Insert length characters
$length = \tpkarras\KEF\Tools\convertCharacter(strlen($row));
$row = \tpkarras\KEF\Tools\encodeOctet(strlen($length)).$length.$row;

	if(!is_null($iv)){
	
	$length = \tpkarras\KEF\Tools\convertCharacter(strlen($iv));
	$row = \tpkarras\KEF\Tools\encodeOctet(strlen($length)).$length.$iv.$row;

	}

	if(preg_match("/gcm|ccm/", $cipher)){
	
	$length = \tpkarras\KEF\Tools\convertCharacter(strlen($tag));
	$row = \tpkarras\KEF\Tools\encodeOctet(strlen($length)).$length.$tag.$row;

	}

//Buffer
array_push($buffer, strlen($row));
fwrite($tmp, $row);

unset($row);

$current_range++;

//Cycle through passphrases
	if(count($passphrase) > 1){

	$multi_encrypt_split_current++;

		if($multi_encrypt_split_current == $multi_encrypt_split){

		$current_passphrase = next($passphrase);
		$multi_encrypt_split_current = 0;

			if($current_passphrase === false){
	
			$current_passphrase = reset($passphrase);

			}
	
		}

	}
	
	
	if(!is_null($progress)){

	$progress($current_progress, $total_length);
		
	}

}

	if(!is_null($progress)){

	unset($current_progress);
	unset($progress);
		
	}

//File creation
	if(isset($file)){
	
	fwrite($file, $octets);
	
	} else {
		
	$current_data = $octets;
	
	}

rewind($tmp);

foreach($buffer as $l){
	
	if(isset($file)){
		
	fwrite($file, fread($tmp, $l));
	
	} else {
		
	$current_data .= fread($tmp, $l);
	
	}
	
}

fclose($tmp);

	if(isset($file)){

	fclose($file);

	return true;

	} else {

	return $current_data;

	}

}

//Class for KEF encrypted files
class KEFData {

private $data = null;
private $content_type = null;
private $content_length = null;
private $byte_range = null;
private $multi_encrypt_split = null;
private $cipher = null;
private $checksum_original = null;
private $header_length = null;
private $buffer_size = null;
private $file_buffer = null;
private $web_buffer = null;

public function setBufferSize(int $buffer_size){

	if($buffer_size < \tpkarras\KEF\Settings\MIN_BUFFER_SIZE){

	$this->clearData();

	throw new \tpkarras\KEF\Exceptions\InvalidValueError("Less than minimum buffer size");

	}

$this->buffer_size = $buffer_size;

}

//Buffer to store data on memory temporarily
private function buffer(int $level = 1){

	if($level < 1){

	throw new \tpkarras\KEF\Exceptions\InvalidValueError("Parameter \"level\" less than 1");

	}

//CURL buffer
	if(is_string($this->data) && preg_match("/^https?\:\/\/(?:www\.)?[^\s]+(?:\.[a-z])+/", strtolower($this->data))){

	return ($this->web_buffer)($this->data, $this->buffer_size, $level);

//File buffer
	} else {
		
	return ($this->file_buffer)($this->data, $this->buffer_size, $level);
	
	}

}

public function getContentType(){
	
return $this->content_type;

}

//Content length for original and encrypted file
public function getLength(){
	
return $this->content_length;

}

//Checksum for original and encrypted file
public function getChecksum(){

return $this->checksum_original;

}

//Internal function to clean up failed initialization
private function clearData(){

	if(!is_null($this->buffer_size)){

	$this->buffer_size = null;

	}

	if(!is_null($this->data)){

		if(is_resource($this->data)){

		fclose($this->data);

		}

	$this->data = null;

	}

	if(!is_null($this->cipher)){
	
	$this->cipher = null;

	}

	if(!is_null($this->content_length)){
	
	$this->content_length = null;

	}

	if(!is_null($this->checksum_original)){
	
	$this->checksum_original = null;

	}

	if(!is_null($this->byte_range)){
	
	$this->byte_range = null;

	}

	if(!is_null($this->multi_encrypt_split)){
	
	$this->byte_range = null;

	}

	if(!is_null($this->content_type)){
	
	$this->content_type = null;

	}

}

//Internal function to import data
private function importData($data){

//Prepare data if file/URL/string
	if(is_resource($data)){
	
	$this->data = $data;
		
	} else if(preg_match("/^https?\:\/\/(?:www\.)?[^\s]+(?:\.[a-z])+/", strtolower($data))){
	
	$data = htmlentities($data);

	$this->data = $data;

	} else if(is_file($data)){

	$this->data = fopen($data, "rb");

	} else {

	$this->data = tmpfile();

	fwrite($this->data, $data);
	
	}

//Preperation

$buffer_level = 1;

$data = $this->buffer($buffer_level);

	if(is_array($data)){

	$data = $data[2];

	}

$current_position = 0;
$data_start = 0;
$octet_count = null;
$size_array_element = 0;
$content_type = "";
$checksum = "";
$cipher = [];
$character_length = 0;
$character = "";
$total_length = 0;
$is_solo_character = false;
//Load data
while(true){

$byte = substr($data, $current_position, 1);
$current_position++;

//Buffer if end of data
	if($current_position == $this->buffer_size){
	
	$data_start = $current_position + $data_start;

	$buffer_level++;

	$current_position = 0;

	$data = $this->buffer($buffer_level);

		if(is_array($data)){

		$data = $data[2];

		}

	}

	if(!is_null($octet_count) && $character_length > 0){

	$character .= $byte;
	$character_length--;
	$octet_count--;
	
		if($character_length == 0 && is_null($this->content_length)){
				
		$total_length = $total_length + \tpkarras\KEF\Tools\convertCharacter($character);
		$character = "";
			
		}
		
		if($octet_count == 0){
		
			if(is_null($this->content_length)){
					
			$this->content_length = $total_length;
			unset($total_length);
			$is_solo_character = true;
		
			} else if(is_null($this->byte_range)){

			$character = \tpkarras\KEF\Tools\convertCharacter($character);

			if($character < \tpkarras\KEF\Settings\MIN_BYTES || $character > \tpkarras\KEF\Settings\MAX_BYTES){

			$this->clearData();

			throw new \tpkarras\KEF\Exceptions\InvalidValueError("Invalid byte range");

			}

		$this->byte_range = $character;
		$character = "";
			
		} else if(is_null($this->multi_encrypt_split)){
		
		$this->multi_encrypt_split = \tpkarras\KEF\Tools\convertCharacter($character);
		$character = "";
		$is_solo_character = false;

		}

		$octet_count = null;

		}
		
	continue;
	
	} else {

	$number = hexdec(bin2hex($byte));

	}

//Octet conversion

	if($number == 255){

	$size_array_element = $size_array_element + ($number >> 1) + 1;

	} else if($number <= 128){

	$size_array_element = $size_array_element + $number;

		if(is_null($octet_count)){

		$octet_count = $size_array_element;
		$size_array_element = 0;

			if(!$is_solo_character){

			continue;
			
			}

		}

	} else if ($number > 128){

	$this->clearData();

	throw new \tpkarras\KEF\Exceptions\FileError(3);

	}

//Data population

	if(!is_null($octet_count)){

		if(is_null($this->cipher) && isset($cipher)){

		array_push($cipher, $size_array_element);

		$size_array_element = 0;

		} else if((is_null($this->content_length) || is_null($this->byte_range) || is_null($this->multi_encrypt_split)) && $character_length == 0){

			if($size_array_element > 0){
			
			$character_length = $size_array_element;
			$size_array_element = 0;
			$octet_count--;
			
			} else {
				
			$character_length = $octet_count;
			
			}
			
		continue;
			
		} else if(is_null($this->content_type)){
	
		$content_type .= \tpkarras\KEF\Tools\convertCharacter($size_array_element);

		$size_array_element = 0;

		} else if(is_null($this->checksum_original)){
	
		$octet_count--;

			if($number <= 128){

			$hex = dechex($size_array_element);

				if(strlen($hex) & 1){

				$hex = "0".$hex;

				}

			$checksum .= $hex;

			$size_array_element = 0;

			}

		}

		if(is_null($this->cipher) && count($cipher) == $octet_count){
	
		try {

		$this->cipher = \tpkarras\KEF\Tools\convertCipher($cipher);

		} catch (Exception $e){
	
		$this->clearData();

		throw new \tpkarras\KEF\Exceptions\FileError(3);

		}

		unset($cipher);

		$octet_count = null;

		continue;

		} else if(is_null($this->content_type) && strlen($content_type) == $octet_count){
	
		$this->content_type = $content_type;

		unset($content_type);

		$octet_count = null;

		continue;

		} else if(is_null($this->checksum_original) && $octet_count == 0){
	
		$this->checksum_original = $checksum;
		unset($checksum);

		$octet_count = null;
		$this->header_length = $current_position + $data_start;
		
		break;

		}

	}

}

unset($current_position);
unset($data_start);

}

//Initialization function
public function __construct($data, int $buffer_size = 0, callable|null $file_buffer = null, callable|null $web_buffer = null){
	
	if(empty($data)){
		
	throw new \tpkarras\KEF\Exceptions\MissingRequiredParametersError();
	
	}
	
	if(!is_resource($data) && !is_string($data)){
	
	throw new \tpkarras\KEF\Exceptions\InvalidValueError();
	
	}
	
	if(is_string($data)){

	$slash = "/";

		if(strpos(strtolower(PHP_OS), "win") !== false){
		
		$excluded_characters = "/[\<\>\:\|\?\*]|CON|PRN|AUX|NUL|COM1|COM2|COM3|COM4|COM5|COM6|COM7|COM8|COM9|LPT1|LPT2|LPT3|LPT4|LPT5|LPT6|LPT7|LPT8|LPT9/";

			if(strpos($data, "\\") !== false){
			
			$slash = "\\";
			$data = str_replace(["\t", "\n", "\r", "\v", "\e", "\f", "\x"], ["\\t", "\\n", "\\r", "\\v", "\\e", "\\f", "\\x"], $data);

			}

		foreach(explode($slash, $data) as $k => $v){
		
			if($k == 0 && preg_match("/^[A-Z]{1}\:$/", $v)){
				
			continue;
			
			}

			if(preg_match($excluded_characters, $v)){
			
			throw new \tpkarras\KEF\Exceptions\InvalidValueError("Excluded characters found");

			}
			
		}
		
		}
		
	foreach(str_split($data) as $v){
	
		if(\tpkarras\KEF\Tools\convertCharacter($v) <= 31){

		throw new \tpkarras\KEF\Exceptions\InvalidValueError("Excluded characters found");

		}

	}
		
	}

	if(!is_null($web_buffer)){
		
	$this->web_buffer = $web_buffer;

	} else {

	$this->web_buffer = function(string $data, int $buffer_size, int $level){
		
	$response_code = null;

	$checksum = null;

	$total_length = null;

	$ch = curl_init($data);

	curl_setopt($ch, CURLOPT_HTTPHEADER, ["Range: bytes=".$buffer_size * ($level - 1)."-".$buffer_size * $level - 1]);

	curl_setopt($ch, CURLOPT_USERAGENT, "tpkarras/KEF/1.5.26.3 (https://github.com/tpkarras)");

	curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);

	curl_setopt($ch, CURLOPT_HEADERFUNCTION,

	function($curl, $header) use (&$response_code, &$checksum, &$total_length) {

	$len = strlen($header);

		if(preg_match("/\d{3}/", $header, $response) && is_null($response_code)){
		
		$response_code = intval($response[0]);
		unset($response);

		} else {
		
		$header = explode(':', $header, 2);

			if(count($header) == 2){
		
				if(strtolower($header[0]) == "content-length" && is_null($total_length)){
		
				$total_length = intval(trim($header[1]));
					
				}

				if(strtolower($header[0]) == "etag" && is_null($checksum)){
		
				$checksum = str_replace("\"", "", trim($header[1]));

				}

			}

		}

	return $len;
	
	}

	);

	$buffer = curl_exec($ch);

	curl_close($ch);

		if(array_search($response_code, [200, 206]) === false){

		throw new \tpkarras\KEF\Exceptions\FileError(2);

		}

	//Array for CURL buffer info
		
	$info = array();

	$info[0] = $checksum;
	$info[1] = $total_length;
	$info[2] = $buffer;

	return $info;

	};

	}

	if(!is_null($file_buffer)){
		
	$this->file_buffer = $file_buffer;
		
	} else {

	$this->file_buffer = function($data, int $buffer_size, int $level){

	fseek($data, $buffer_size * ($level - 1));

	$buffer = fread($data, $buffer_size);

		if($buffer === false){

		throw new \tpkarras\KEF\Exceptions\FileError(2);

		}

	rewind($data);

		if(strlen($buffer) == 0){

		throw new \tpkarras\KEF\Exceptions\InvalidValueError("Buffer is not supposed to be empty");

		}
		
	return $buffer;

	};

	}

	if($buffer_size != 0){

	$this->setBufferSize($buffer_size);

	} else {

	$this->buffer_size = \tpkarras\KEF\Settings\MIN_BUFFER_SIZE;

	}

$this->importData($data);

}

//Decryption function
public function decrypt(array $passphrase, int $start = 0, int $end = -1, $output = null, HashContext|null $hash = null){

	if(!is_null($output) && !is_string($output) && !is_resource($output) && !is_bool($output)){
		
	throw new \tpkarras\KEF\Exceptions\InvalidValueError();
		
	}
	
	if (is_resource($output)){
		
		if(fstat($output)["size"] != 0){
			
		throw new \tpkarras\KEF\Exceptions\InvalidValueError("Output is not empty");
		
		}
		
	$uri = stream_get_meta_data($output)['uri'];
		
		if(isset($uri) && !preg_match("/\:\/\//", $uri) && !is_writable($uri)){
				
		throw new \tpkarras\KEF\Exceptions\FileError(1);
		
		}
		
	unset($uri);
				
	} else if(is_string($output)){
		
	$slash = "/";

		if(strpos(strtolower(PHP_OS), "win") !== false){
		
		$excluded_characters = "/[\<\>\:\|\?\*]|CON|PRN|AUX|NUL|COM1|COM2|COM3|COM4|COM5|COM6|COM7|COM8|COM9|LPT1|LPT2|LPT3|LPT4|LPT5|LPT6|LPT7|LPT8|LPT9/";

			if(strpos($output, "\\") !== false){
			
			$slash = "\\";
			$output = str_replace(["\t", "\n", "\r", "\v", "\e", "\f", "\x"], ["\\t", "\\n", "\\r", "\\v", "\\e", "\\f", "\\x"], $output);

			}

		foreach(explode($slash, $output) as $k => $v){
		
			if($k == 0 && preg_match("/^[A-Z]{1}\:$/", $v)){
				
			continue;
			
			}

			if(preg_match($excluded_characters, $v)){
			
			throw new \tpkarras\KEF\Exceptions\InvalidValueError("Excluded characters found");

			}
			
		}
		
		}

	foreach(str_split($output) as $v){
	
		if(\tpkarras\KEF\Tools\convertCharacter($v) <= 31){

		throw new \tpkarras\KEF\Exceptions\InvalidValueError("Excluded characters found");

		}

	}

		if(strpos($output, $slash) !== false && !is_dir(preg_replace("/".preg_quote($slash)."[^".preg_quote($slash)."]+$/", "", $output))){

		throw new \tpkarras\KEF\Exceptions\InvalidValueError("Not a directory");
		
		}

		if(is_file($output)){
		
		throw new \tpkarras\KEF\Exceptions\FileError(0);

		}

		if(file_put_contents($output, "") === false){
		
		throw new \tpkarras\KEF\Exceptions\FileError(1);

		}

	$output = fopen($output, "wb");

	}

	if(empty($passphrase)){
	
	throw new \tpkarras\KEF\Exceptions\MissingRequiredParametersError();

	}

//Check if passphrases are non-empty strings
foreach($passphrase as $p){
	
	if(!is_string($p)){
	
	throw new \tpkarras\KEF\Exceptions\InvalidValueError("Passphrase in array is not a string");

	}

	if(empty($p)){

	throw new \tpkarras\KEF\Exceptions\MissingRequiredParametersError();

	}

}

//Multiple passphrases requirement if file was encrypted with multi-encrypt feature
	if($this->multi_encrypt_split > 0 && count($passphrase) == 1){

	throw new \tpkarras\KEF\Exceptions\InvalidValueError("This file has been encrypted with multiple passphrases, only 1 passphrase is in array");
	
	}

$multi_encrypt_split = $this->multi_encrypt_split;

//Decryption preperation

$current_position = $this->header_length;

$buffer_level = 1;
$data = $this->buffer($buffer_level);

	if(is_array($data)){

	$data = $data[2];

	}
	
while($current_position > $this->buffer_size){

$buffer_level++;
$temp_data = $this->buffer($buffer_level);

	if(is_array($data)){

	$temp_data = $temp_data[2];

	}

$data .= $temp_data;
unset($temp_data);
$current_position = $current_position - $this->buffer_size;

}

$aad = substr($data, 0, $this->header_length);

$data = str_split($data, $this->buffer_size)[$buffer_level - 1];

//Check if valid range

	if($start < 0 || $end < -1){

	throw new \tpkarras\KEF\Exceptions\InvalidValueError("\"\$start\"/\"\$end\" cannot be less than 0");

	}

	if($start > $this->content_length - 1 || $end > $this->content_length - 1){

	throw new \tpkarras\KEF\Exceptions\InvalidValueError("\"\$start\"/\"\$end\" greater than original byte range");

	}

	if($end > -1 && ($start > $end || $end < $start)){
	
	throw new \tpkarras\KEF\Exceptions\InvalidValueError("\"\$start\"/\"\$end\" has invalid range");

	}

$has_iv = false;

	if(\tpkarras\KEF\Tools\supportsIV($this->cipher) > 0){
	
	$has_iv = true;

	}

$has_tag = false;

	if(preg_match("/gcm|ccm/", $this->cipher)){

	$has_tag = true;

	}

//Set up triggers

	if($end == -1){
	
	$end = $this->content_length - 1;

	}

$trigger = 0;
$index = 0;
$offset = $start;

	if($offset >= $this->byte_range){

	while($offset >= $this->byte_range){

	$offset = $offset - $this->byte_range;
	
	$trigger++;
	$index++;

		if($multi_encrypt_split > 0){

			if(!isset($multi_encrypt_split_current)){

			$multi_encrypt_split_current = 1;

			} else {

			$multi_encrypt_split_current++;

			}

		if($multi_encrypt_split_current == $multi_encrypt_split){

		$current_passphrase = next($passphrase);
		$multi_encrypt_split_current = 0;

			if($current_passphrase === false){
	
			$current_passphrase = reset($passphrase);

			}
	
		}

	}

		if($has_iv){
	
		$trigger++;

		}

		if($has_tag){
	
		$trigger++;

		}

	}

		if($has_tag || $has_iv){

		$trigger++;

		}

	}

$start_trigger = $trigger;
$trigger = 0;
$trim = $end;

	if($trim >= $this->byte_range){

	while($trim >= $this->byte_range){

	$trim = $trim - $this->byte_range;

	$trigger++;

		if($has_iv){
	
		$trigger++;

		}

		if($has_tag){
	
		$trigger++;

		}

	}

	}
	
$trim++;
$end_trigger = $trigger - $start_trigger;

while($end_trigger < 0){

$end_trigger++;

}

unset($trigger);

//Second preperation phase

$current_data = "";
$current_length = null;
$decrypted_data = "";

	if($multi_encrypt_split > 0 && !isset($multi_encrypt_split_current)){

	$multi_encrypt_split_current = 0;

	}

	if(!isset($current_passphrase)){

	$current_passphrase = reset($passphrase);

	}

$started = false;

//Decryption loop

while(true){

//Get length character

	if(is_null($current_length)){
	
	$size_array_element = 0;
	$number = hexdec(bin2hex(substr($data, $current_position, 1)));
	$current_position++;
	
	while(true){
	
		if($number == 255){

		$size_array_element = $size_array_element + ($number >> 1) + 1;
		$number = hexdec(bin2hex(substr($data, $current_position, 1)));
		$current_position++;

		} else if($number <= 128){

		$size_array_element = $size_array_element + $number;
		$length = $size_array_element;
		unset($size_array_element);
		break;

		} else if ($number > 128){
		
		$this->clearData();

		throw new \tpkarras\KEF\Exceptions\FileError(3);

		}
	
	}

	} else {
	
	$length = $current_length;

	}

//Buffer

$remaining = $this->buffer_size - $current_position;

	if($remaining < $length){

	$current_data = substr($data, $current_position, $remaining);

	$remaining = $length - $remaining;

	$current_position = $current_position + strlen($current_data);

	while($remaining > 0){

		if($current_position == $this->buffer_size){
	
		$current_position = 0;

		$buffer_level++;

		$data = $this->buffer($buffer_level);

			if(is_array($data)){

			$data = $data[2];

			}

		}

	$remainder = substr($data, $current_position, $remaining);

	$current_position = $current_position + strlen($remainder);

	$remaining = $remaining - strlen($remainder);

	$current_data .= $remainder;

	unset($remainder);

	}

	}

//Convert length character

	if(is_null($current_length)){

		if(isset($remainder)){
	
		$current_length = \tpkarras\KEF\Tools\convertCharacter($remainder);

		unset($remainder);

		} else {

		$current_length = \tpkarras\KEF\Tools\convertCharacter(substr($data, $current_position, $length));

		$current_position = $current_position + $length;

		}

	continue;

	}

//Retrieve data with length from character

	if(!is_null($current_length)){

		if(strlen($current_data) != $length){
	
		$current_data = substr($data, $current_position, $length);

		$current_position = $current_position + $length;

		}

	$current_length = null;

		if($started && $end_trigger > 0){

		$end_trigger--;

		} else if($start_trigger > 0){

		$start_trigger--;

		}

	if($start_trigger == 0){

		if(!isset($current_tag)){

			if($has_tag){
	
			$current_tag = $current_data;
			$current_data = "";
			continue;

			} else {
	
			$current_tag = null;

			}

		}

		if(!isset($current_iv)){

			if($has_iv){
	
			$current_iv = $current_data;
			$current_data = "";

			continue;

			} else {
	
			$current_iv = null;

			}

		}

//Decrypt function

	$decrypted = openssl_decrypt($current_data, $this->cipher, $current_passphrase, OPENSSL_RAW_DATA, $current_iv, $current_tag, $aad.\tpkarras\KEF\Tools\encodeOctet($index));

		if(!$started){
	
		$started = true;

		}

//Check if decryption worked

		if(is_bool($decrypted) || is_null($decrypted)){
	
		throw new \tpkarras\KEF\Exceptions\OpenSSLError();

		}

//Retrieve range of data

//Start
		if(isset($offset)){

		$decrypted = substr($decrypted, $offset);

			if($end_trigger == 0){
	
			$trim = $trim - $offset;

			}

		unset($offset);

		}

//End
		if($end_trigger == 0 && isset($trim)){
		
			if(!is_null($hash)){
				
			hash_update($hash, substr($decrypted, 0, $trim));
				
			}
		
			if(is_null($output)){
			
			$decrypted = substr($decrypted, 0, $trim);
			$decrypted_data .= $decrypted;
			
			} else {
				
				if($output === true){
			
				echo substr($decrypted, 0, $trim);
				flush();
				
				} else if(is_resource($output)){
					
				fwrite($output, substr($decrypted, 0, $trim));
				
				}
				
			}

		unset($trim);

		} else {
			
			if(!is_null($hash)){
				
			hash_update($hash, $decrypted);
				
			}

			if(is_null($output)){
			
			$decrypted_data .= $decrypted;
			
			} else {
				
				if($output === true){
			
				echo $decrypted;
				flush();
				
				} else if(is_resource($output)){
					
				fwrite($output, $decrypted);
				
				}
				
			}

		}

		unset($decrypted);
		unset($current_tag);
		unset($current_iv);
		
		$index++;
		$current_data = "";

//Cycle through passphrases
			if($multi_encrypt_split > 0){

			$multi_encrypt_split_current++;

				if($multi_encrypt_split_current == $multi_encrypt_split){

				$current_passphrase = next($passphrase);
				$multi_encrypt_split_current = 0;

					if($current_passphrase === false){
	
					$current_passphrase = reset($passphrase);

					}
	
				}

			}

//Finally
			if($end_trigger == 0){

			break;

			}

			continue;

		}

	}

}

unset($started);

	if(is_null($output)){

	return $decrypted_data;

	}

}

}

